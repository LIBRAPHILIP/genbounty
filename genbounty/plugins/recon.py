"""Passive recon: crawl, technology hints, and common misconfigurations."""

from __future__ import annotations

import re

from genbounty.models import Finding, ScanContext
from genbounty.plugins.base import BaseDetectorPlugin
from genbounty.plugins.registry import register
from genbounty.web.crawler import crawl_sync
from genbounty.web.http import HttpClient


_TECH = (
    ("server", re.compile(r"cloudflare", re.I), "Cloudflare"),
    ("server", re.compile(r"nginx/([\d.]+)", re.I), "nginx"),
    ("server", re.compile(r"Apache/([\d.]+)", re.I), "Apache"),
    ("x-powered-by", re.compile(r".+"), "X-Powered-By"),
    ("body", re.compile(r"wp-content/", re.I), "WordPress"),
    ("body", re.compile(r"__NEXT_DATA__", re.I), "Next.js"),
    ("body", re.compile(r"graphql", re.I), "GraphQL endpoint hint"),
)


@register
class ReconPlugin(BaseDetectorPlugin):
    plugin_id = "recon"
    kinds = frozenset({"url"})

    def __init__(self, client: HttpClient | None = None, max_pages: int = 6):
        self.client = client
        self.max_pages = max_pages

    def get_metadata(self) -> dict:
        return {
            "id": self.plugin_id,
            "name": "Passive recon",
            "kind": "web-passive",
            "invocation": "async-crawl",
            "installed": True,
            "judges": False,
            "kinds": sorted(self.kinds),
        }

    def run(self, ctx: ScanContext):
        client = ctx.http or self.client or HttpClient()
        pages = crawl_sync(ctx.target, client=client, max_pages=self.max_pages)
        return {"pages": pages}

    def parse_results(self, raw) -> list:
        pages = raw.get("pages") or []
        found = []
        techs = []
        for page in pages:
            if page.status == 0:
                continue
            for source, pattern, label in _TECH:
                haystack = page.body if source == "body" else page.headers.get(source, "")
                match = pattern.search(haystack or "")
                if match and label not in techs:
                    techs.append(label + (":" + match.group(0)[:40] if source != "body" else ""))
            if "index of /" in page.body.lower() and page.status == 200:
                found.append({"kind": "listing", "url": page.url})
            if re.search(r"Traceback \(most recent call last\)|SQL syntax|Whoops!", page.body):
                found.append({"kind": "debug", "url": page.url})
        if techs:
            found.append({"kind": "tech", "url": pages[0].url if pages else "", "techs": techs})
        if pages:
            found.append({"kind": "crawl", "count": len(pages), "urls": [page.url for page in pages if page.status]})
        return found

    def normalize_to_report(self, parsed, ctx: ScanContext) -> list[Finding]:
        findings = []
        for item in parsed:
            kind = item["kind"]
            if kind == "tech":
                findings.append(
                    Finding(
                        title="Technology hints",
                        description="Passive fingerprints from headers and HTML: " + ", ".join(item["techs"]),
                        severity_claimed="informational",
                        steps_to_reproduce=f"Fetch {ctx.target} and read Server, X-Powered-By, and the HTML.",
                        impact="Technology disclosure helps targeting. It is not, by itself, a vulnerability.",
                        affected_assets=[ctx.target],
                        evidence_urls=[ctx.target],
                        detector_id="tech-detect",
                        plugin_id=self.plugin_id,
                        confidence="low",
                        impact_score="informational",
                        location={"file": ctx.target, "line": None, "contract": "", "function": ""},
                        evidence_snippet=", ".join(item["techs"]),
                    )
                )
            elif kind == "listing":
                findings.append(
                    Finding(
                        title="Directory listing",
                        description=f"{item['url']} looks like an open directory index.",
                        severity_claimed="medium",
                        steps_to_reproduce=f"Open {item['url']}.",
                        impact="An index can expose backups and source that were not linked.",
                        affected_assets=[item["url"]],
                        evidence_urls=[item["url"]],
                        recommendation="Disable autoindex on this location.",
                        detector_id="dir-listing",
                        plugin_id=self.plugin_id,
                        confidence="medium",
                        impact_score="medium",
                        location={"file": item["url"], "line": None, "contract": "", "function": ""},
                        evidence_snippet="Index of /",
                    )
                )
            elif kind == "debug":
                findings.append(
                    Finding(
                        title="Debug or stack trace in the response",
                        description=f"{item['url']} included a framework error or SQL error string.",
                        severity_claimed="medium",
                        steps_to_reproduce=f"Request {item['url']} and view the body.",
                        impact="Verbose errors can leak paths, queries, or versions.",
                        affected_assets=[item["url"]],
                        evidence_urls=[item["url"]],
                        recommendation="Return a generic error page in production.",
                        detector_id="debug-banner",
                        plugin_id=self.plugin_id,
                        confidence="medium",
                        impact_score="medium",
                        location={"file": item["url"], "line": None, "contract": "", "function": ""},
                        evidence_snippet="error banner",
                    )
                )
        return findings

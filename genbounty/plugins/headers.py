"""Security header checks against a live HTTPS response."""

from __future__ import annotations

from genbounty.models import Finding, ScanContext
from genbounty.plugins.base import BaseDetectorPlugin
from genbounty.plugins.registry import register
from genbounty.web.http import HttpClient


_CHECKS = (
    ("strict-transport-security", "high", "HSTS is missing.", "Browsers can be downgraded to cleartext on a later visit."),
    ("content-security-policy", "medium", "Content-Security-Policy is missing.", "The origin has no declared policy for scripts and frames."),
    ("x-content-type-options", "low", "X-Content-Type-Options is missing.", "Browsers may MIME-sniff a response."),
    ("x-frame-options", "low", "Clickjacking header is missing.", "The page can be framed unless CSP frame-ancestors is set."),
    ("referrer-policy", "informational", "Referrer-Policy is missing.", "Full URLs may leak in the Referer header."),
    ("permissions-policy", "informational", "Permissions-Policy is missing.", "Powerful browser features are left at default."),
)


@register
class HeadersPlugin(BaseDetectorPlugin):
    plugin_id = "headers"
    kinds = frozenset({"url"})

    def __init__(self, client: HttpClient | None = None):
        self.client = client

    def get_metadata(self) -> dict:
        return {
            "id": self.plugin_id,
            "name": "Security headers",
            "kind": "web-passive",
            "invocation": "in-process",
            "installed": True,
            "judges": False,
            "kinds": sorted(self.kinds),
        }

    def run(self, ctx: ScanContext):
        client = ctx.http or self.client or HttpClient()
        page = client.get(ctx.target)
        return {"page": page}

    def parse_results(self, raw) -> list:
        page = raw["page"]
        if page.status == 0:
            return [{"kind": "fetch", "detail": page.error or "fetch failed", "url": page.url}]
        headers = {key.lower(): value for key, value in page.headers.items()}
        found = []
        for name, severity, title, impact in _CHECKS:
            if name == "x-frame-options" and "frame-ancestors" in headers.get("content-security-policy", ""):
                continue
            if name not in headers:
                found.append({"header": name, "severity": severity, "title": title, "impact": impact, "url": page.url})
        cors = headers.get("access-control-allow-origin", "")
        if cors.strip() == "*":
            found.append({
                "header": "access-control-allow-origin",
                "severity": "medium",
                "title": "CORS allows any origin.",
                "impact": "A browser on any site can read responses if credentials are not also locked down.",
                "url": page.url,
            })
        return found

    def normalize_to_report(self, parsed, ctx: ScanContext) -> list[Finding]:
        findings = []
        for item in parsed:
            if item.get("kind") == "fetch":
                findings.append(
                    Finding(
                        title="Target could not be fetched",
                        description=item.get("detail") or "fetch failed",
                        severity_claimed="informational",
                        affected_assets=[ctx.target],
                        detector_id="fetch",
                        plugin_id=self.plugin_id,
                        confidence="high",
                        impact_score="informational",
                        location={"file": ctx.target, "line": None, "contract": "", "function": ""},
                    )
                )
                continue
            findings.append(
                Finding(
                    title=item["title"],
                    description=item["impact"],
                    severity_claimed=item["severity"],
                    steps_to_reproduce=f"Request {item['url']} and inspect the response headers.",
                    impact=item["impact"],
                    proof_of_concept=f"Response is missing {item['header']}.",
                    affected_assets=[item["url"]],
                    evidence_urls=[item["url"]],
                    recommendation=f"Set a deliberate {item['header']} value for this origin.",
                    detector_id="header:" + item["header"],
                    plugin_id=self.plugin_id,
                    confidence="high",
                    impact_score=item["severity"],
                    location={"file": item["url"], "line": None, "contract": "", "function": ""},
                    evidence_snippet=item["header"],
                )
            )
        return findings

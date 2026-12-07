"""Probe a short list of sensitive paths. SPA fallbacks are ignored."""

from __future__ import annotations

from urllib.parse import urljoin, urlparse

from genbounty.models import Finding, ScanContext
from genbounty.plugins.base import BaseDetectorPlugin
from genbounty.plugins.registry import register
from genbounty.web.http import HttpClient


_PATHS = (
    "/.env",
    "/.git/HEAD",
    "/server-status",
    "/phpinfo.php",
    "/wp-config.php",
    "/backup.zip",
    "/.DS_Store",
    "/robots.txt",
    "/.well-known/security.txt",
)

_ENV = ("DB_PASSWORD", "AWS_SECRET", "PRIVATE_KEY", "API_KEY=")


@register
class SensitiveFilesPlugin(BaseDetectorPlugin):
    plugin_id = "sensitive"
    kinds = frozenset({"url"})

    def __init__(self, client: HttpClient | None = None):
        self.client = client

    def get_metadata(self) -> dict:
        return {
            "id": self.plugin_id,
            "name": "Exposed sensitive paths",
            "kind": "web-passive",
            "invocation": "in-process",
            "installed": True,
            "judges": False,
            "kinds": sorted(self.kinds),
        }

    def run(self, ctx: ScanContext):
        client = ctx.http or self.client or HttpClient()
        root = _origin(ctx.target)
        home = client.get(root + "/")
        pages = []
        for path in _PATHS:
            pages.append((path, client.get(urljoin(root + "/", path.lstrip("/")))))
        return {"home": home, "pages": pages}

    def parse_results(self, raw) -> list:
        home_body = raw["home"].body if raw["home"].status == 200 else ""
        found = []
        for path, page in raw["pages"]:
            if page.status != 200 or not page.body:
                continue
            if home_body and page.body.strip() == home_body.strip():
                continue
            content_type = page.headers.get("content-type", "")
            interesting = _interesting(path, page.body, content_type)
            if not interesting:
                continue
            found.append({"path": path, "url": page.url, "note": interesting, "snippet": page.body[:240]})
        return found

    def normalize_to_report(self, parsed, ctx: ScanContext) -> list[Finding]:
        findings = []
        for item in parsed:
            severity = "high" if item["path"] in ("/.env", "/.git/HEAD", "/wp-config.php") else "low"
            findings.append(
                Finding(
                    title=f"Exposed path {item['path']}",
                    description=item["note"],
                    severity_claimed=severity,
                    steps_to_reproduce=f"GET {item['url']} and compare the body with the site homepage.",
                    impact="A public file may leak configuration or source. Confirm it is not an intentional disclosure.",
                    proof_of_concept=item["snippet"],
                    affected_assets=[item["url"]],
                    evidence_urls=[item["url"]],
                    recommendation="Remove the file from the web root or block it at the edge.",
                    detector_id="exposed-path",
                    plugin_id=self.plugin_id,
                    confidence="medium",
                    impact_score=severity,
                    location={"file": item["url"], "line": None, "contract": "", "function": ""},
                    evidence_snippet=item["snippet"],
                )
            )
        return findings


def _origin(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _interesting(path: str, body: str, content_type: str) -> str:
    text = body.strip()
    if path == "/.git/HEAD" and text.startswith("ref:"):
        return "The server returned a git HEAD ref."
    if path == "/.env" and any(token in text for token in _ENV):
        return "The body looks like an environment file."
    if path == "/robots.txt" and "disallow:" in text.lower():
        return "robots.txt names disallowed paths worth reviewing."
    if path == "/.well-known/security.txt" and "contact:" in text.lower():
        return "security.txt is published."
    if path in ("/server-status", "/phpinfo.php") and "php" in text.lower():
        return "The body looks like a server diagnostic page."
    if path == "/wp-config.php" and "DB_NAME" in text:
        return "wp-config.php contents appear in the response."
    if path == "/backup.zip" and not content_type.startswith("text/html"):
        return "A non-HTML backup response was returned."
    if path == "/.DS_Store" and content_type.startswith("application/"):
        return "A DS_Store payload was returned."
    return ""

"""Semgrep wrapper (`semgrep --config auto --json`)."""

from __future__ import annotations

from genbounty.models import Finding, ScanContext, normalize_severity
from genbounty.plugins.command_plugin import CommandDetector
from genbounty.plugins.registry import register


@register
class SemgrepPlugin(CommandDetector):
    plugin_id = "semgrep"
    binary_name = "semgrep"
    kinds = frozenset({"file", "directory"})

    def get_metadata(self) -> dict:
        meta = super().get_metadata()
        meta["name"] = "Semgrep"
        meta["homepage"] = "https://github.com/semgrep/semgrep"
        return meta

    def build_command(self, ctx: ScanContext, binary: str) -> list[str]:
        return [binary, "--config", "auto", "--json", "--quiet", ctx.target]

    def unwrap(self, data):
        if isinstance(data, dict) and isinstance(data.get("results"), list):
            return data["results"]
        return super().unwrap(data)

    def to_finding(self, item, ctx):
        if not isinstance(item, dict):
            return None
        extra = item.get("extra") or {}
        severity = normalize_severity(extra.get("severity") or "medium")
        path = str(item.get("path") or ctx.target)
        start = (item.get("start") or {}).get("line")
        check = str(item.get("check_id") or "semgrep")
        message = str(extra.get("message") or check)
        return Finding(
            title=check[:180],
            description=message[:4000],
            severity_claimed=severity,
            steps_to_reproduce=f"Semgrep rule {check} at {path}:{start or '?'}.",
            impact="Static rule match. GenLayer decides if it is a payable vulnerability.",
            proof_of_concept=str(extra.get("lines") or message)[:1200],
            affected_assets=[path],
            recommendation=str(extra.get("fix") or "Review the matched lines.")[:1000],
            detector_id=check,
            plugin_id=self.plugin_id,
            confidence=str(extra.get("metadata", {}).get("confidence", "medium") if isinstance(extra.get("metadata"), dict) else "medium"),
            impact_score=severity,
            location={"file": path, "line": start, "contract": "", "function": ""},
            evidence_snippet=str(extra.get("lines") or "")[:800],
        )

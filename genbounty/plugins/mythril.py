"""Mythril wrapper (`myth analyze <file> -o json`)."""

from __future__ import annotations

from genbounty.models import Finding, ScanContext, normalize_severity
from genbounty.plugins.command_plugin import CommandDetector
from genbounty.plugins.registry import register


@register
class MythrilPlugin(CommandDetector):
    plugin_id = "mythril"
    binary_name = "myth"
    kinds = frozenset({"file"})

    def get_metadata(self) -> dict:
        meta = super().get_metadata()
        meta["name"] = "Mythril"
        meta["homepage"] = "https://github.com/Consensys/mythril"
        return meta

    def build_command(self, ctx: ScanContext, binary: str) -> list[str]:
        return [binary, "analyze", ctx.target, "-o", "json"]

    def unwrap(self, data):
        if isinstance(data, dict):
            issues = data.get("issues")
            if isinstance(issues, list):
                return issues
        return super().unwrap(data)

    def to_finding(self, item, ctx):
        if not isinstance(item, dict):
            return None
        title = str(item.get("title") or item.get("swc-id") or "Mythril issue")
        severity = normalize_severity(item.get("severity") or "medium")
        description = str(item.get("description") or "")
        filename = str(item.get("filename") or ctx.target)
        lineno = item.get("lineno")
        return Finding(
            title=title[:180],
            description=description[:4000] or title,
            severity_claimed=severity,
            steps_to_reproduce=f"Mythril flagged {filename}:{lineno or '?'}.",
            impact="Symbolic-execution candidate. GenLayer decides payout eligibility.",
            proof_of_concept=str(item.get("code") or description)[:1200],
            affected_assets=[filename],
            recommendation="Reproduce the transaction sequence Mythril describes, then submit the trace.",
            detector_id=str(item.get("swc-id") or "mythril"),
            plugin_id=self.plugin_id,
            confidence="medium",
            impact_score=severity,
            location={"file": filename, "line": lineno, "contract": str(item.get("contract") or ""), "function": str(item.get("function") or "")},
            evidence_snippet=str(item.get("code") or "")[:800],
        )

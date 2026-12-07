"""Nuclei wrapper. Template findings stay candidates."""

from __future__ import annotations

from genbounty.models import Finding, ScanContext, normalize_severity
from genbounty.plugins.command_plugin import CommandDetector
from genbounty.plugins.registry import register


@register
class NucleiPlugin(CommandDetector):
    plugin_id = "nuclei"
    binary_name = "nuclei"
    kinds = frozenset({"url"})

    def get_metadata(self) -> dict:
        meta = super().get_metadata()
        meta["name"] = "Nuclei"
        meta["homepage"] = "https://github.com/projectdiscovery/nuclei"
        return meta

    def build_command(self, ctx: ScanContext, binary: str) -> list[str]:
        return [binary, "-u", ctx.target, "-jsonl", "-silent", "-disable-update-check"]

    def to_finding(self, item, ctx):
        if not isinstance(item, dict):
            return None
        info = item.get("info") or {}
        name = str(info.get("name") or item.get("template-id") or "Nuclei match")
        severity = normalize_severity(info.get("severity") or "informational")
        matched = str(item.get("matched-at") or item.get("host") or ctx.target)
        description = str(info.get("description") or name)
        template = str(item.get("template-id") or "nuclei")
        return Finding(
            title=name[:180],
            description=description[:4000],
            severity_claimed=severity,
            steps_to_reproduce=f"Nuclei template {template} matched {matched}.",
            impact="Template match. Confirm it is in the bounty scope before GenLayer adjudication.",
            proof_of_concept=str(item.get("matcher-name") or matched)[:1000],
            affected_assets=[matched],
            evidence_urls=[matched] if matched.startswith("https://") else [],
            recommendation=str(info.get("remediation") or "Validate the matched response and patch the exposed behavior.")[:1000],
            detector_id=template,
            plugin_id=self.plugin_id,
            confidence="medium",
            impact_score=severity,
            location={"file": matched, "line": None, "contract": "", "function": ""},
            evidence_snippet=str(item.get("extracted-results") or matched)[:800],
        )

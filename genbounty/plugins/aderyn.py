"""Aderyn wrapper. Skipped when the binary is absent."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from genbounty.models import Finding, ScanContext, normalize_severity
from genbounty.plugins.command_plugin import CommandDetector
from genbounty.plugins.process import decode, run_tool, tool_path
from genbounty.plugins.base import ToolMissing
from genbounty.plugins.registry import register


@register
class AderynPlugin(CommandDetector):
    plugin_id = "aderyn"
    binary_name = "aderyn"
    kinds = frozenset({"file", "directory"})

    def get_metadata(self) -> dict:
        meta = super().get_metadata()
        meta["name"] = "Aderyn"
        meta["homepage"] = "https://github.com/Cyfrin/aderyn"
        return meta

    def run(self, ctx: ScanContext):
        binary = tool_path(self.binary_name)
        if not binary:
            raise ToolMissing("missing", "aderyn is not on PATH. Install Aderyn to enable this detector.")
        folder = tempfile.TemporaryDirectory(prefix="genbounty-aderyn-")
        report = os.path.join(folder.name, "aderyn.json")
        try:
            target = ctx.target if os.path.isdir(ctx.target) else str(Path(ctx.target).parent)
            proc = run_tool([binary, target, "-o", report], target, int(ctx.timeout or 180))
            stdout = ""
            if os.path.exists(report):
                stdout = Path(report).read_text(encoding="utf-8", errors="replace")
            return {
                "stdout": stdout or decode(proc.stdout),
                "stderr": decode(proc.stderr),
                "log": decode(proc.stderr)[-4000:],
                "exit_code": proc.returncode,
                "command": [binary, target, "-o", report],
            }
        finally:
            folder.cleanup()

    def build_command(self, ctx, binary):
        return [binary, ctx.target]

    def unwrap(self, data):
        if isinstance(data, dict):
            highs = data.get("high_issues") or {}
            lows = data.get("low_issues") or {}
            items = []
            for bucket, severity in ((highs, "high"), (lows, "low")):
                issues = bucket.get("issues") if isinstance(bucket, dict) else bucket
                for issue in issues or []:
                    if isinstance(issue, dict):
                        issue = dict(issue)
                        issue["_severity"] = severity
                        items.append(issue)
            return items
        return super().unwrap(data)

    def to_finding(self, item, ctx):
        if not isinstance(item, dict):
            return None
        title = str(item.get("title") or item.get("detector_name") or "Aderyn issue")
        instances = item.get("instances") or []
        first = instances[0] if instances and isinstance(instances[0], dict) else {}
        path = str(first.get("contract_path") or ctx.target)
        line = first.get("line_no")
        severity = normalize_severity(item.get("_severity") or "medium")
        description = str(item.get("description") or title)
        return Finding(
            title=title[:180],
            description=description[:4000],
            severity_claimed=severity,
            steps_to_reproduce=f"Review {path}:{line or '?'} reported by Aderyn.",
            impact="Aderyn candidate. GenLayer decides whether it is in scope and payable.",
            proof_of_concept=description[:1200],
            affected_assets=[path],
            recommendation="Read the Aderyn issue and confirm it against the source.",
            detector_id=str(item.get("detector_name") or "aderyn"),
            plugin_id=self.plugin_id,
            confidence="medium",
            impact_score=severity,
            location={"file": path, "line": line, "contract": "", "function": ""},
            evidence_snippet=description[:800],
        )

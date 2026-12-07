"""OWASP ZAP baseline wrapper. Optional."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from genbounty.models import Finding, ScanContext, normalize_severity
from genbounty.plugins.base import ToolMissing
from genbounty.plugins.command_plugin import CommandDetector
from genbounty.plugins.process import decode, run_tool, tool_path
from genbounty.plugins.registry import register


@register
class ZapPlugin(CommandDetector):
    plugin_id = "zap"
    binary_name = "zap-baseline.py"
    kinds = frozenset({"url"})

    def get_metadata(self) -> dict:
        meta = super().get_metadata()
        meta["name"] = "OWASP ZAP baseline"
        meta["homepage"] = "https://www.zaproxy.org/"
        return meta

    def build_command(self, ctx, binary):
        return [binary, "-t", ctx.target]

    def run(self, ctx: ScanContext):
        binary = tool_path(self.binary_name) or tool_path("zap.sh")
        if not binary:
            raise ToolMissing("missing", "zap-baseline.py is not on PATH. ZAP was skipped.")
        folder = tempfile.TemporaryDirectory(prefix="genbounty-zap-")
        report = os.path.join(folder.name, "zap.json")
        try:
            proc = run_tool([binary, "-t", ctx.target, "-J", report], None, int(ctx.timeout or 180))
            stdout = Path(report).read_text(encoding="utf-8", errors="replace") if os.path.exists(report) else decode(proc.stdout)
            return {
                "stdout": stdout,
                "stderr": decode(proc.stderr),
                "log": decode(proc.stderr)[-4000:],
                "exit_code": 0 if stdout else proc.returncode,
                "command": [binary, "-t", ctx.target, "-J", report],
            }
        finally:
            folder.cleanup()

    def unwrap(self, data):
        if isinstance(data, dict):
            site = data.get("site") or []
            alerts = []
            for entry in site if isinstance(site, list) else [site]:
                if isinstance(entry, dict):
                    alerts.extend(entry.get("alerts") or [])
            return alerts
        return super().unwrap(data)

    def to_finding(self, item, ctx):
        if not isinstance(item, dict):
            return None
        risk = str(item.get("riskdesc") or item.get("risk") or "Low")
        severity = "high" if risk.lower().startswith("high") else "medium" if risk.lower().startswith("medium") else "low"
        name = str(item.get("name") or item.get("alert") or "ZAP alert")
        description = str(item.get("desc") or name)
        url = str(item.get("url") or ctx.target)
        return Finding(
            title=name[:180],
            description=_plain(description)[:4000],
            severity_claimed=normalize_severity(severity),
            steps_to_reproduce=f"ZAP baseline reported this on {url}.",
            impact="Active/passive baseline candidate from OWASP ZAP.",
            proof_of_concept=_plain(str(item.get("evidence") or ""))[:1000],
            affected_assets=[url],
            evidence_urls=[url] if url.startswith("https://") else [],
            recommendation=_plain(str(item.get("solution") or ""))[:1000],
            detector_id=str(item.get("pluginid") or "zap"),
            plugin_id=self.plugin_id,
            confidence=str(item.get("confidence") or ""),
            impact_score=severity,
            location={"file": url, "line": None, "contract": "", "function": ""},
            evidence_snippet=_plain(str(item.get("evidence") or description))[:800],
        )


def _plain(value: str) -> str:
    return value.replace("<p>", " ").replace("</p>", " ").replace("<br>", " ")

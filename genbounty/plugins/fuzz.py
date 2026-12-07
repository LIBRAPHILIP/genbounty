"""Optional Echidna and Foundry wrappers.

Fuzzing is slow and often needs a harness. These plugins run only when the
binary exists and the user includes them. A missing binary is a skip, not a
failed scan.
"""

from __future__ import annotations

import os
from pathlib import Path

from genbounty.models import Finding, ScanContext
from genbounty.plugins.base import BaseDetectorPlugin, ToolMissing
from genbounty.plugins.process import decode, run_tool, tool_path
from genbounty.plugins.registry import register


class _FuzzPlugin(BaseDetectorPlugin):
    kinds = frozenset({"file", "directory"})
    binary_name = ""

    def get_metadata(self) -> dict:
        return {
            "id": self.plugin_id,
            "name": self.plugin_id,
            "kind": "fuzzer",
            "invocation": "subprocess",
            "binary": tool_path(self.binary_name) or "",
            "installed": bool(tool_path(self.binary_name)),
            "judges": False,
            "kinds": sorted(self.kinds),
            "optional": True,
        }

    def supports(self, ctx: ScanContext) -> bool:
        # Fuzzers are opt-in so a default scan does not hang on a campaign.
        return False

    def run(self, ctx: ScanContext):
        binary = tool_path(self.binary_name)
        if not binary:
            raise ToolMissing("missing", f"{self.binary_name} is not installed.")
        argv = self.command(binary, ctx)
        cwd = ctx.target if os.path.isdir(ctx.target) else str(Path(ctx.target).parent)
        proc = run_tool(argv, cwd if os.path.isdir(cwd) else None, int(ctx.timeout or 180))
        return {
            "stdout": decode(proc.stdout),
            "stderr": decode(proc.stderr),
            "log": (decode(proc.stdout) + "\n" + decode(proc.stderr))[-8000:],
            "exit_code": proc.returncode,
            "command": argv,
        }

    def command(self, binary: str, ctx: ScanContext) -> list[str]:
        raise NotImplementedError

    def parse_results(self, raw) -> list:
        text = ((raw.get("stdout") or "") + "\n" + (raw.get("stderr") or "")).strip()
        if not text:
            return []
        return [{"text": text, "exit_code": raw.get("exit_code")}]

    def normalize_to_report(self, parsed, ctx: ScanContext) -> list[Finding]:
        if not parsed:
            return []
        item = parsed[0]
        failed = item.get("exit_code") not in (0, None)
        if not failed and "failed" not in item["text"].lower():
            return []
        return [
            Finding(
                title=f"{self.plugin_id} reported a failing run",
                description=item["text"][:4000],
                severity_claimed="high",
                steps_to_reproduce=f"Re-run {self.binary_name} on {ctx.target} with the same harness.",
                impact="A fuzzer counterexample is a candidate. GenLayer still has to judge impact and scope.",
                proof_of_concept=item["text"][:2000],
                affected_assets=[ctx.target],
                recommendation="Reduce the counterexample to a Solidity test and submit that trace.",
                detector_id=self.plugin_id,
                plugin_id=self.plugin_id,
                confidence="medium",
                impact_score="high",
                location={"file": ctx.target, "line": None, "contract": "", "function": ""},
                evidence_snippet=item["text"][:800],
            )
        ]


@register
class EchidnaPlugin(_FuzzPlugin):
    plugin_id = "echidna"
    binary_name = "echidna"

    def command(self, binary, ctx):
        return [binary, ctx.target]


@register
class FoundryPlugin(_FuzzPlugin):
    plugin_id = "foundry"
    binary_name = "forge"

    def supports(self, ctx: ScanContext) -> bool:
        return False

    def command(self, binary, ctx):
        root = ctx.target if os.path.isdir(ctx.target) else str(Path(ctx.target).parent)
        return [binary, "test", "--root", root, "-vv"]

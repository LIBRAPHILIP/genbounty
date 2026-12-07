"""Shared shape for CLI wrappers. Each tool is still its own registered class."""

from __future__ import annotations

import json
import os
from pathlib import Path

from genbounty.models import Finding, ScanContext
from genbounty.plugins.base import BaseDetectorPlugin, ToolMissing
from genbounty.plugins.process import decode, run_tool, tool_path


class CommandDetector(BaseDetectorPlugin):
    binary_name = ""
    kinds = frozenset()

    def get_metadata(self) -> dict:
        binary = tool_path(self.binary_name) if self.binary_name else None
        return {
            "id": self.plugin_id,
            "name": self.plugin_id,
            "kind": "external",
            "invocation": "subprocess",
            "binary": binary or "",
            "installed": bool(binary),
            "judges": False,
            "kinds": sorted(self.kinds),
        }

    def build_command(self, ctx: ScanContext, binary: str) -> list[str]:
        raise NotImplementedError

    def run(self, ctx: ScanContext):
        binary = tool_path(self.binary_name)
        if not binary:
            raise ToolMissing(
                "missing",
                f"{self.binary_name} is not on PATH. This detector was skipped; other detectors still run.",
            )
        argv = self.build_command(ctx, binary)
        cwd = ctx.target if os.path.isdir(ctx.target) else str(Path(ctx.target).parent)
        proc = run_tool(argv, cwd if os.path.isdir(cwd) else None, int(ctx.timeout or 180))
        return {
            "stdout": decode(proc.stdout),
            "stderr": decode(proc.stderr),
            "log": decode(proc.stderr)[-4000:],
            "exit_code": proc.returncode,
            "command": argv,
        }

    def parse_results(self, raw) -> list:
        text = (raw.get("stdout") or "").strip()
        if not text:
            if raw.get("exit_code") not in (0, None):
                raise _fail(raw)
            return []
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            # JSONL
            rows = []
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
            if rows:
                return rows
            if raw.get("exit_code") not in (0, None):
                raise _fail(raw)
            return []
        return self.unwrap(data)

    def unwrap(self, data) -> list:
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            for key in ("results", "findings", "issues", "matches"):
                if isinstance(data.get(key), list):
                    return data[key]
            return [data]
        return []

    def normalize_to_report(self, parsed, ctx: ScanContext) -> list[Finding]:
        findings = []
        for item in parsed:
            finding = self.to_finding(item, ctx)
            if finding is not None:
                findings.append(finding)
        return findings

    def to_finding(self, item: dict, ctx: ScanContext) -> Finding | None:
        raise NotImplementedError

    def _status(self, raw, findings, failed):
        if findings:
            return "partial" if failed else "ok"
        if isinstance(raw, dict) and raw.get("exit_code") not in (0, None):
            return "failed"
        return "ok"


def _fail(raw):
    from genbounty.plugins.base import ToolFailed

    tail = (raw.get("stderr") or raw.get("stdout") or "").strip().splitlines()
    return ToolFailed("tool_failed", (tail[-1] if tail else "tool failed")[:300])

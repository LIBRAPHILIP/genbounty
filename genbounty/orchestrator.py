"""Run the detectors that apply to a target and build one report."""

from __future__ import annotations

import os
import re
from pathlib import Path

from genbounty.models import ScanContext
from genbounty.plugins.registry import create_many
from genbounty.report.render import build_document
from genbounty.scope.immunefi import annotate


_ADDRESS = re.compile(r"^0x[a-fA-F0-9]{40}$")
_OPTIONAL = {"echidna", "foundry"}


def classify_target(target: str) -> ScanContext:
    text = (target or "").strip()
    if text.startswith("https://"):
        return ScanContext(target=text, kind="url")
    if _ADDRESS.fullmatch(text):
        return ScanContext(target=text, kind="address", address=text)
    path = Path(text)
    if path.is_dir():
        return ScanContext(target=str(path), kind="directory")
    if path.is_file():
        ctx = ScanContext(target=str(path), kind="file")
        if path.suffix == ".sol":
            ctx.source_text = path.read_text(encoding="utf-8", errors="replace")
        return ctx
    raise FileNotFoundError(text)


def scan(
    target: str,
    plugins: list[str] | None = None,
    scope: dict | None = None,
    detectors: str = "high",
    extra_args: list[str] | None = None,
    timeout: int = 180,
    http=None,
    chain: str = "ethereum",
    source_text: str = "",
    post_process=None,
) -> dict:
    ctx = classify_target(target)
    ctx.detectors = detectors
    ctx.extra_args = list(extra_args or [])
    ctx.timeout = timeout
    ctx.http = http
    ctx.scope = scope
    ctx.chain = chain
    if source_text:
        ctx.source_text = source_text
    if ctx.kind == "address":
        ctx.address = ctx.target
    explicit = set(plugins or [])
    selected = create_many(plugins)
    runs = []
    findings = []
    for plugin in selected:
        opted_in = plugin.plugin_id in explicit
        if plugin.plugin_id in _OPTIONAL and not opted_in:
            continue
        if not plugin.supports(ctx) and not (opted_in and ctx.kind in plugin.kinds):
            from genbounty.models import PluginRun

            runs.append(PluginRun(plugin.plugin_id, "skipped", "not applicable to " + ctx.kind))
            continue
        # Explicit optional fuzzers have supports() == False. Force them when named.
        if plugin.plugin_id in _OPTIONAL and opted_in:
            plugin.supports = lambda _ctx, _plugin=plugin: True  # type: ignore[method-assign]
        result = plugin.execute(ctx)
        runs.append(result)
        findings.extend(result.findings)
    if scope:
        annotate(findings, scope)
    return build_document(ctx, findings, runs, scope)


def default_plugins_for(kind: str) -> list[str]:
    if kind == "url":
        return ["recon", "headers", "sensitive", "nuclei", "zap"]
    if kind == "address":
        return ["token", "patterns", "slither"]
    return ["patterns", "slither", "token", "aderyn", "mythril", "semgrep"]

"""Solidity pattern detectors that do not require Slither.

These are candidates. They look at function bodies, not single keywords,
and they never assign a bounty.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from genbounty.models import Finding, ScanContext
from genbounty.plugins.base import BaseDetectorPlugin
from genbounty.plugins.registry import register


_FUNC = re.compile(
    r"function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*([^{;]*)\{",
    re.MULTILINE,
)
_CONTRACT = re.compile(r"\bcontract\s+([A-Za-z_][A-Za-z0-9_]*)")


@register
class PatternPlugin(BaseDetectorPlugin):
    plugin_id = "patterns"
    kinds = frozenset({"file", "directory"})

    def get_metadata(self) -> dict:
        return {
            "id": self.plugin_id,
            "name": "Solidity pattern detectors",
            "kind": "solidity-heuristic",
            "invocation": "in-process",
            "installed": True,
            "judges": False,
            "kinds": sorted(self.kinds),
            "detectors": ["reentrancy-call-before-write", "tx-origin-auth", "unchecked-lowlevel", "open-mint", "untrusted-delegatecall"],
        }

    def run(self, ctx: ScanContext):
        files = _solidity_files(ctx)
        units = []
        for path, text in files:
            units.extend(_functions(path, text))
        return {"units": units, "files": [item[0] for item in files]}

    def parse_results(self, raw) -> list:
        found = []
        for unit in raw.get("units") or []:
            found.extend(_analyze(unit))
        return found

    def normalize_to_report(self, parsed, ctx: ScanContext) -> list[Finding]:
        findings = []
        for item in parsed:
            findings.append(
                Finding(
                    title=item["title"],
                    description=item["description"],
                    severity_claimed=item["severity"],
                    steps_to_reproduce=item["steps"],
                    impact=item["impact"],
                    proof_of_concept=item["snippet"],
                    affected_assets=[item["file"]],
                    recommendation=item["recommendation"],
                    detector_id=item["detector"],
                    plugin_id=self.plugin_id,
                    confidence="medium",
                    impact_score=item["severity"],
                    location={
                        "file": item["file"],
                        "line": item["line"],
                        "contract": item["contract"],
                        "function": item["function"],
                    },
                    evidence_snippet=item["snippet"],
                )
            )
        return findings


def _solidity_files(ctx: ScanContext) -> list[tuple[str, str]]:
    if ctx.source_text.strip():
        return [("Target.sol", ctx.source_text)]
    target = Path(ctx.target)
    paths = [target] if target.is_file() else sorted(target.rglob("*.sol"))
    found = []
    for path in paths:
        if path.suffix != ".sol" or not path.is_file():
            continue
        if "node_modules" in path.parts or "out" in path.parts:
            continue
        try:
            found.append((str(path), path.read_text(encoding="utf-8", errors="replace")))
        except OSError:
            continue
    return found


def _functions(path: str, text: str) -> list[dict]:
    contract = "contract"
    units = []
    for match in _CONTRACT.finditer(text):
        contract = match.group(1)
    for match in _FUNC.finditer(text):
        name = match.group(1)
        header = match.group(3) or ""
        start = match.end() - 1
        end = _matching_brace(text, start)
        if end <= start:
            continue
        body = text[start : end + 1]
        line = text.count("\n", 0, match.start()) + 1
        units.append(
            {
                "file": path,
                "contract": contract,
                "function": name,
                "header": header,
                "body": body,
                "line": line,
            }
        )
    return units


def _matching_brace(text: str, open_at: int) -> int:
    depth = 0
    for index in range(open_at, len(text)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
    return -1


def _analyze(unit: dict) -> list[dict]:
    body = unit["body"]
    header = unit["header"].lower()
    found = []
    call_at = _external_call_at(body)
    write_at = _balance_write_at(body)
    if call_at is not None and write_at is not None and call_at < write_at:
        found.append(_issue(
            unit,
            "reentrancy-call-before-write",
            "high",
            "External call happens before the balance write.",
            "A withdraw-style function sends value and only then updates storage. An external callee can re-enter.",
            "Update the balance before the external call, or use a reentrancy guard, then ask GenLayer to grade the impact.",
        ))
    if re.search(r"\btx\.origin\b", body):
        found.append(_issue(
            unit,
            "tx-origin-auth",
            "high",
            "Authorization uses tx.origin.",
            "tx.origin is the original signer, so a malicious contract in the call chain can pass the check.",
            "Authorize with msg.sender.",
        ))
    if re.search(r"\.call\s*\{?", body) or re.search(r"\.send\s*\(", body):
        if not re.search(r"require\s*\(\s*(ok|success|sent)", body) and "bool ok" not in body and "(bool ok" not in body and "(bool success" not in body:
            # Only flag when the call's success value is ignored.
            if re.search(r"\.send\s*\(", body) or re.search(r"\.call\{[^}]*\}\s*\(", body) or re.search(r"\.call\s*\(", body):
                if not re.search(r"\(bool\s+\w+\s*(,|\))", body):
                    found.append(_issue(
                        unit,
                        "unchecked-lowlevel",
                        "medium",
                        "A low-level call does not check the success flag.",
                        "A failed send can look like a successful state change.",
                        "Check the returned bool and revert on failure.",
                    ))
    if unit["function"] == "mint" and "onlyowner" not in header.replace(" ", "") and "internal" not in header and "private" not in header:
        if "external" in header or "public" in header:
            found.append(_issue(
                unit,
                "open-mint",
                "critical",
                "mint is externally reachable without an onlyOwner-style modifier.",
                "An open mint can inflate supply if the body does not apply its own auth.",
                "Confirm the function body. If mint is ungated, treat it as a candidate critical and let GenLayer decide.",
            ))
    if "delegatecall" in body and not re.search(r"delegatecall\(\s*address\(this\)", body):
        found.append(_issue(
            unit,
            "untrusted-delegatecall",
            "high",
            "delegatecall target is not hard-coded to this contract.",
            "delegatecall runs the callee's code in this contract's storage.",
            "Restrict the target to a trusted implementation.",
        ))
    return found


def _external_call_at(body: str):
    match = re.search(r"\.call\s*(\{|\()", body)
    if match:
        return match.start()
    match = re.search(r"\.transfer\s*\(|\.send\s*\(", body)
    if match:
        return match.start()
    return None


def _balance_write_at(body: str):
    match = re.search(r"balances?\s*\[[^\]]+\]\s*(=|\-=|\+=)", body)
    if match:
        return match.start()
    match = re.search(r"\b(balanceOf|_balances)\b[^\n]{0,80}=", body)
    if match:
        return match.start()
    return None


def _issue(unit, detector, severity, title, impact, recommendation):
    snippet = "\n".join(unit["body"].splitlines()[:18])[:800]
    return {
        "detector": detector,
        "severity": severity,
        "title": f"{detector} in {unit['contract']}.{unit['function']}",
        "description": title + " " + impact,
        "impact": impact,
        "recommendation": recommendation,
        "snippet": snippet,
        "steps": (
            f"1. Open {unit['file']}:{unit['line']} function {unit['function']}.\n"
            "2. Read the highlighted control flow.\n"
            "3. Submit the candidate to GenLayer with this snippet as the proof of concept."
        ),
        "file": unit["file"],
        "line": unit["line"],
        "contract": unit["contract"],
        "function": unit["function"],
    }

"""Immunefi-style scope files.

The scanner can mark a candidate as likely in or out of scope. That hint is
not the bounty decision. GenLayer reads the program rules on-chain.
"""

from __future__ import annotations

import json
from pathlib import Path

from genbounty.models import Finding


def load_scope(path: str) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("scope file must be a JSON object")
    assets = data.get("assets") or []
    if not isinstance(assets, list):
        raise ValueError("assets must be a list")
    return {
        "name": str(data.get("name") or ""),
        "assets": [
            {
                "target": str(item.get("target") or item.get("url") or ""),
                "type": str(item.get("type") or "other"),
                "in_scope": bool(item.get("in_scope", True)),
            }
            for item in assets
            if isinstance(item, dict)
        ],
        "impacts": data.get("impacts") if isinstance(data.get("impacts"), dict) else {},
        "out_of_scope": [str(item) for item in data.get("out_of_scope") or []],
        "known_issues": [str(item) for item in data.get("known_issues") or []],
    }


def program_rules_text(scope: dict) -> str:
    lines = [scope.get("name") or "Bounty program", "In-scope assets:"]
    for asset in scope.get("assets") or []:
        state = "in scope" if asset.get("in_scope") else "out of scope"
        lines.append(f"- {asset.get('target')} ({asset.get('type')}, {state})")
    if scope.get("impacts"):
        lines.append("Impacts:")
        for key, value in scope["impacts"].items():
            lines.append(f"- {key}: {value}")
    if scope.get("out_of_scope"):
        lines.append("Out of scope: " + "; ".join(scope["out_of_scope"]))
    if scope.get("known_issues"):
        lines.append("Known issues: " + "; ".join(scope["known_issues"]))
    return "\n".join(lines)


def annotate(findings: list[Finding], scope: dict) -> None:
    assets = scope.get("assets") or []
    out_terms = [item.lower() for item in scope.get("out_of_scope") or []]
    known = [item.lower() for item in scope.get("known_issues") or []]
    for finding in findings:
        blob = " ".join(
            [finding.title, finding.description, " ".join(finding.affected_assets)]
        ).lower()
        matched = []
        for asset in assets:
            target = asset.get("target") or ""
            if target and target.lower() in blob:
                matched.append(asset)
        if any(term and term in blob for term in out_terms):
            finding.scope_hint = "candidate_out_of_scope"
            finding.scope_note = "The text matches an out-of-scope phrase in the program file."
        elif matched and all(not asset.get("in_scope") for asset in matched):
            finding.scope_hint = "candidate_out_of_scope"
            finding.scope_note = "The matched asset is marked out of scope."
        elif matched and any(asset.get("in_scope") for asset in matched):
            finding.scope_hint = "candidate_in_scope"
            finding.scope_note = "The matched asset is listed in scope. GenLayer still decides."
        else:
            finding.scope_hint = "unlisted"
            finding.scope_note = "No scope asset matched this candidate."
        for issue in known:
            if issue and issue in blob:
                finding.scope_note += " It also resembles a known issue."
                break

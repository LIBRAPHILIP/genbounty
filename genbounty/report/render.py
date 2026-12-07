"""JSON, Markdown, and PDF reports. Every finding is marked as a candidate."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from genbounty.models import SEVERITY_RANK, Finding, PluginRun, ScanContext
from genbounty.report.pdf import render_pdf


SCHEMA = "genbounty.report.v1"
BANNER = (
    "These are candidate findings. GenLayer is the source of truth for validity, "
    "severity, in-scope status, duplicates, and payout eligibility."
)


def build_document(ctx: ScanContext, findings: list[Finding], runs: list[PluginRun], scope: dict | None) -> dict:
    ordered = sorted(findings, key=lambda item: (-SEVERITY_RANK.get(item.severity_claimed, 0), item.plugin_id, item.title))
    submissions = [submission_for(item, ctx) for item in ordered]
    return {
        "schema": SCHEMA,
        "banner": BANNER,
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "target": {"ref": ctx.target, "kind": ctx.kind, "chain": ctx.chain, "address": ctx.address},
        "scope": scope or {},
        "tools": [run.summary() for run in runs],
        "findings": [item.to_dict() for item in ordered],
        "submission": submissions[0] if submissions else empty_submission(ctx),
        "submissions": submissions,
    }


def submission_for(finding: Finding, ctx: ScanContext) -> dict:
    assets = ", ".join(finding.affected_assets) or ctx.target
    urls = ", ".join(finding.evidence_urls)
    steps = finding.steps_to_reproduce or "Review the evidence snippet and the affected asset."
    poc = finding.proof_of_concept or finding.evidence_snippet or finding.description
    return {
        "title": finding.title[:200],
        "description": _clip(finding.description, 4000),
        "claimed_severity": finding.severity_claimed,
        "steps": _clip(steps, 4000),
        "impact": _clip(finding.impact or finding.description, 2000),
        "poc": _clip(poc, 4000),
        "affected_assets": _clip(assets, 1000),
        "evidence_urls": urls,
        "candidate_only": True,
        "detector_id": finding.detector_id,
        "plugin_id": finding.plugin_id,
        "scope_hint": finding.scope_hint,
    }


def empty_submission(ctx: ScanContext) -> dict:
    return {
        "title": "",
        "description": "",
        "claimed_severity": "none",
        "steps": "",
        "impact": "",
        "poc": "",
        "affected_assets": ctx.target,
        "evidence_urls": ctx.target if ctx.kind == "url" else "",
        "candidate_only": True,
        "detector_id": "",
        "plugin_id": "",
        "scope_hint": "unreviewed",
    }


def to_json(document: dict) -> str:
    return json.dumps(document, indent=2, sort_keys=False)


def to_markdown(document: dict) -> str:
    lines = [
        f"# GenBounty scan — {document['target']['ref']}",
        "",
        f"> {document['banner']}",
        "",
        f"- Generated: {document['generated_at']}",
        f"- Kind: {document['target']['kind']}",
        "",
        "## Tools",
        "",
        "| Detector | Status | Findings | Detail |",
        "| --- | --- | --- | --- |",
    ]
    for tool in document["tools"]:
        detail = str(tool.get("detail") or "").replace("|", "/")
        lines.append(f"| {tool['id']} | {tool['status']} | {tool['finding_count']} | {detail[:160]} |")
    lines.extend(["", "## Candidates", ""])
    if not document["findings"]:
        lines.append("No candidate findings.")
    for index, finding in enumerate(document["findings"], start=1):
        loc = finding.get("location") or {}
        place = loc.get("file") or ""
        if loc.get("line"):
            place += f":{loc['line']}"
        lines.extend(
            [
                f"### {index}. {finding['title']}",
                "",
                f"- Claimed severity: `{finding['severity_claimed']}`",
                f"- Detector: `{finding['plugin_id']}` / `{finding['detector_id']}`",
                f"- Confidence: {finding.get('confidence') or 'n/a'}; impact score: {finding.get('impact_score') or 'n/a'}",
                f"- Scope hint: {finding.get('scope_hint')} — {finding.get('scope_note') or ''}",
                f"- Location: {place}",
                "",
                finding["description"],
                "",
                "**Impact.** " + (finding.get("impact") or ""),
                "",
                "**Recommendation.** " + (finding.get("recommendation") or ""),
                "",
                "**Evidence.**",
                "",
                "```",
                (finding.get("evidence_snippet") or "").strip(),
                "```",
                "",
            ]
        )
    sub = document.get("submission") or {}
    if sub.get("title"):
        lines.extend(
            [
                "## Primary submission payload",
                "",
                "This object matches the Intelligent Contract `submit_report` fields. "
                "Submitting it does not make it valid.",
                "",
                "```json",
                json.dumps({key: sub[key] for key in ("title", "description", "claimed_severity", "steps", "impact", "poc", "affected_assets", "evidence_urls")}, indent=2),
                "```",
                "",
            ]
        )
    return "\n".join(lines)


def to_pdf(document: dict) -> bytes:
    lines = [
        "GenBounty candidate report",
        document["banner"],
        "Target: " + document["target"]["ref"],
        "Generated: " + document["generated_at"],
        "",
    ]
    for tool in document["tools"]:
        lines.append(f"Tool {tool['id']}: {tool['status']} ({tool['finding_count']})")
    lines.append("")
    for finding in document["findings"]:
        lines.append(finding["severity_claimed"].upper() + "  " + finding["title"])
        lines.append(finding["description"][:200])
        lines.append("Detector: " + finding["plugin_id"] + "/" + finding["detector_id"])
        lines.append("")
    if not document["findings"]:
        lines.append("No candidate findings.")
    return render_pdf("GenBounty report", lines)


def _clip(value: str, limit: int) -> str:
    text = str(value or "")
    return text if len(text) <= limit else text[:limit]

"""Structured findings. The scanner proposes them. GenLayer decides them."""

from __future__ import annotations

from dataclasses import dataclass, field


SEVERITY_RANK = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "informational": 1,
    "none": 0,
}

SEVERITIES = ("critical", "high", "medium", "low", "informational", "none")

_ALIASES = {
    "crit": "critical",
    "critical": "critical",
    "high": "high",
    "med": "medium",
    "medium": "medium",
    "low": "low",
    "info": "informational",
    "informational": "informational",
    "optimization": "informational",
    "none": "none",
}


def normalize_severity(value: str, default: str = "informational") -> str:
    text = str(value or "").strip().lower()
    return _ALIASES.get(text, default if text not in SEVERITIES else text)


@dataclass
class Finding:
    title: str
    description: str
    severity_claimed: str
    steps_to_reproduce: str = ""
    impact: str = ""
    proof_of_concept: str = ""
    affected_assets: list[str] = field(default_factory=list)
    evidence_urls: list[str] = field(default_factory=list)
    recommendation: str = ""
    detector_id: str = ""
    plugin_id: str = ""
    confidence: str = ""
    impact_score: str = ""
    location: dict = field(default_factory=dict)
    evidence_snippet: str = ""
    scope_hint: str = "unreviewed"
    scope_note: str = ""
    candidate_only: bool = True
    adjudication: str = "pending_genlayer"

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "description": self.description,
            "severity_claimed": normalize_severity(self.severity_claimed),
            "steps_to_reproduce": self.steps_to_reproduce,
            "impact": self.impact,
            "proof_of_concept": self.proof_of_concept,
            "affected_assets": list(self.affected_assets),
            "evidence_urls": list(self.evidence_urls),
            "recommendation": self.recommendation,
            "detector_id": self.detector_id,
            "plugin_id": self.plugin_id,
            "confidence": self.confidence,
            "impact_score": self.impact_score,
            "location": dict(self.location),
            "evidence_snippet": self.evidence_snippet,
            "scope_hint": self.scope_hint,
            "scope_note": self.scope_note,
            "candidate_only": True,
            "adjudication": "pending_genlayer",
        }


@dataclass
class PluginRun:
    plugin_id: str
    status: str
    detail: str = ""
    findings: list[Finding] = field(default_factory=list)
    detectors_ran: list[str] = field(default_factory=list)
    detectors_failed: list[str] = field(default_factory=list)
    log: str = ""
    command: list[str] = field(default_factory=list)

    def summary(self) -> dict:
        return {
            "id": self.plugin_id,
            "status": self.status,
            "detail": self.detail,
            "finding_count": len(self.findings),
            "detectors_ran": list(self.detectors_ran),
            "detectors_failed": list(self.detectors_failed),
            "command": list(self.command),
        }


@dataclass
class ScanContext:
    target: str
    kind: str
    source_text: str = ""
    chain: str = "ethereum"
    address: str = ""
    detectors: str = "high"
    extra_args: list[str] = field(default_factory=list)
    timeout: int = 180
    post_process: object | None = None
    http: object | None = None
    scope: dict | None = None

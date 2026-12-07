"""Token and ownership heuristics on Solidity source.

Mint authority, proxy shape, honeypot-style fee controls, and liquidity-lock
mentions are candidates. None of them prove a honeypot or a bounty.
"""

from __future__ import annotations

import re

from genbounty.models import Finding, ScanContext
from genbounty.plugins.base import BaseDetectorPlugin
from genbounty.plugins.patterns import _functions, _solidity_files
from genbounty.plugins.registry import register


@register
class TokenPlugin(BaseDetectorPlugin):
    plugin_id = "token"
    kinds = frozenset({"file", "directory", "address"})

    def get_metadata(self) -> dict:
        return {
            "id": self.plugin_id,
            "name": "Token and ownership checks",
            "kind": "solidity-heuristic",
            "invocation": "in-process",
            "installed": True,
            "judges": False,
            "kinds": sorted(self.kinds),
            "checks": [
                "mint-authority",
                "proxy-shape",
                "ownership",
                "honeypot-indicators",
                "liquidity-lock-mention",
            ],
        }

    def supports(self, ctx: ScanContext) -> bool:
        if ctx.kind == "address":
            return True
        if ctx.kind not in self.kinds:
            return False
        text = ctx.source_text or ""
        if not text and ctx.kind in ("file", "directory"):
            files = _solidity_files(ctx)
            text = "\n".join(body for _, body in files)
        return bool(re.search(r"\b(ERC20|transfer\(|_mint\(|totalSupply)\b", text))

    def run(self, ctx: ScanContext):
        if ctx.kind == "address" and not ctx.source_text:
            from genbounty.crypto.sources import fetch_source

            fetched = fetch_source(ctx.address or ctx.target, ctx.chain)
            files = fetched.get("files") or {}
            return {"files": files, "provider": fetched.get("provider"), "note": fetched.get("note", "")}
        files = _solidity_files(ctx)
        return {"files": {path: text for path, text in files}, "provider": "local", "note": ""}

    def parse_results(self, raw) -> list:
        found = []
        files = raw.get("files") or {}
        if not files and raw.get("note"):
            return [{"detector": "source-unavailable", "severity": "informational", "title": "Verified source was not fetched", "detail": raw["note"], "file": "", "line": None, "snippet": raw["note"]}]
        for path, text in files.items():
            found.extend(_scan_text(path, text))
        return found

    def normalize_to_report(self, parsed, ctx: ScanContext) -> list[Finding]:
        findings = []
        for item in parsed:
            findings.append(
                Finding(
                    title=item["title"],
                    description=item["detail"],
                    severity_claimed=item["severity"],
                    steps_to_reproduce=f"Read {item['file'] or ctx.target} around the matched token control.",
                    impact=item["detail"],
                    proof_of_concept=item.get("snippet") or item["detail"],
                    affected_assets=[item["file"] or ctx.address or ctx.target],
                    recommendation=item.get("recommendation") or "Treat this as a candidate and submit the source excerpt to GenLayer.",
                    detector_id=item["detector"],
                    plugin_id=self.plugin_id,
                    confidence="low",
                    impact_score=item["severity"],
                    location={"file": item.get("file") or "", "line": item.get("line"), "contract": item.get("contract") or "", "function": item.get("function") or ""},
                    evidence_snippet=item.get("snippet") or "",
                )
            )
        return findings


def _scan_text(path: str, text: str) -> list[dict]:
    found = []
    units = _functions(path, text)
    for unit in units:
        header = unit["header"].lower().replace(" ", "")
        body = unit["body"]
        external = "external" in header or "public" in header
        if unit["function"] in ("mint", "_mint") and external and "onlyowner" not in header:
            found.append(_item(unit, "mint-authority", "high", "External mint without an onlyOwner modifier.", "Confirm whether another modifier or a role check gates this mint."))
        if "setfee" in unit["function"].lower() or re.search(r"\b(buyFee|sellFee|_taxFee)\b", body):
            if re.search(r"\b([1-9][0-9])\b", body):
                found.append(_item(unit, "honeypot-indicators", "medium", "Fee setter or a double-digit fee constant is present.", "A high tax is not proof of a honeypot. Quote the fee path in the report."))
        if re.search(r"\b(blacklist|isBot|tradingOpen|maxTxAmount)\b", body):
            found.append(_item(unit, "honeypot-indicators", "medium", "Trading gate, blacklist, or max-transaction control is present.", "These controls are sometimes legitimate. GenLayer has to read the scope."))
    if re.search(r"delegatecall|ERC1967|TransparentUpgradeableProxy|UUPSUpgradeable", text):
        found.append({
            "detector": "proxy-shape",
            "severity": "medium",
            "title": "Proxy or delegatecall shape",
            "detail": "The source mentions a proxy pattern or delegatecall. Implementation changes can move the bounty target.",
            "file": path,
            "line": 1,
            "snippet": "proxy/delegatecall",
            "recommendation": "Pin the implementation address you actually reviewed.",
            "contract": "",
            "function": "",
        })
    if re.search(r"renounceOwnership", text):
        found.append({
            "detector": "ownership",
            "severity": "informational",
            "title": "Ownership can be renounced",
            "detail": "renounceOwnership is present. Whether the owner is already the zero address is an on-chain fact, not something this text can prove.",
            "file": path,
            "line": 1,
            "snippet": "renounceOwnership",
            "recommendation": "Read the current owner from chain state and include that in the evidence URL.",
            "contract": "",
            "function": "renounceOwnership",
        })
    if re.search(r"UNCX|Unicrypt|PinkLock|liquidityLock|lockLP", text, re.I):
        found.append({
            "detector": "liquidity-lock-mention",
            "severity": "informational",
            "title": "Liquidity lock is mentioned in source",
            "detail": "A locker name appears in the source. That does not prove the LP tokens are locked.",
            "file": path,
            "line": 1,
            "snippet": "liquidity lock mention",
            "recommendation": "Link the locker transaction or the locker contract as an evidence URL.",
            "contract": "",
            "function": "",
        })
    return found


def _item(unit, detector, severity, detail, recommendation):
    return {
        "detector": detector,
        "severity": severity,
        "title": f"{detector} in {unit['contract']}.{unit['function']}",
        "detail": detail,
        "file": unit["file"],
        "line": unit["line"],
        "snippet": "\n".join(unit["body"].splitlines()[:12])[:600],
        "recommendation": recommendation,
        "contract": unit["contract"],
        "function": unit["function"],
    }

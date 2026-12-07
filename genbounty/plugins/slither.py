"""Slither plugin.

Wraps the Slither CLI (`slither <path> --json -`) and, if the CLI is absent,
the Slither Python API. This plugin never decides a bounty. It normalizes
detector output into candidate findings for a GenLayer report.

Hooks
- detectors: "all", "high", or a comma-separated detector list
- extra_args: extra CLI flags (solc remaps, exclude, filter-paths)
- post_process: callable(findings) -> findings, applied before the report
- timeout: subprocess timeout; the process is killed and the scan continues
"""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
from pathlib import Path

from genbounty.models import Finding, ScanContext, normalize_severity
from genbounty.plugins.base import BaseDetectorPlugin, ToolFailed, ToolMissing
from genbounty.plugins.process import decode, run_tool, tool_path
from genbounty.plugins.registry import register


log = logging.getLogger("genbounty.slither")

# Curated high-impact Slither detectors. "high" mode passes these to --detect.
HIGH_DETECTORS = (
    "arbitrary-send-erc20",
    "arbitrary-send-erc20-permit",
    "arbitrary-send-eth",
    "controlled-array-length",
    "controlled-delegatecall",
    "delegatecall-loop",
    "encode-packed-collision",
    "incorrect-shift",
    "protected-vars",
    "reentrancy-eth",
    "reentrancy-no-eth",
    "reentrancy-benign",
    "reentrancy-events",
    "rtlo",
    "shadowing-state",
    "suicidal",
    "tx-origin",
    "unchecked-lowlevel",
    "unchecked-send",
    "unchecked-transfer",
    "uninitialized-state",
    "unprotected-upgrade",
    "weak-prng",
)

# A few High-impact checks are treated as critical candidates. Slither itself
# does not emit a Critical impact. The bounty contract still re-grades this.
CRITICAL_CHECKS = {
    "arbitrary-send-eth",
    "controlled-delegatecall",
    "reentrancy-eth",
    "suicidal",
    "unprotected-upgrade",
}

IMPACT_TO_SEVERITY = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "informational": "informational",
    "optimization": "informational",
}

_DETECTOR_ERROR = re.compile(r"error in ([a-z0-9\-]+)", re.IGNORECASE)


@register
class SlitherPlugin(BaseDetectorPlugin):
    plugin_id = "slither"
    kinds = frozenset({"file", "directory"})

    def __init__(
        self,
        detectors: str = "high",
        extra_args: list[str] | None = None,
        timeout: int = 180,
        use_api: bool = False,
        post_process=None,
    ):
        self.detectors = detectors
        self.extra_args = list(extra_args or [])
        self.timeout = timeout
        self.use_api = use_api
        self.post_process = post_process

    def get_metadata(self) -> dict:
        binary = tool_path("slither")
        return {
            "id": self.plugin_id,
            "name": "Slither",
            "kind": "solidity-static",
            "invocation": "python-api" if self.use_api else "subprocess",
            "binary": binary or "",
            "installed": bool(binary) or _api_importable(),
            "homepage": "https://github.com/crytic/slither",
            "detectors_mode": self.detectors,
            "timeout_sec": self.timeout,
            "judges": False,
            "kinds": sorted(self.kinds),
            "methods": ["run", "parse_results", "normalize_to_report", "get_metadata"],
        }

    def run(self, ctx: ScanContext):
        path, cleanup = _materialize(ctx)
        timeout = int(ctx.timeout or self.timeout)
        try:
            mode = (ctx.detectors or self.detectors or "high").strip()
            extra = _sanitize_args(list(ctx.extra_args or []) + self.extra_args)
            selected = _selected_detectors(mode)
            if self.use_api or tool_path("slither") is None:
                if not _api_importable():
                    raise ToolMissing(
                        "slither_missing",
                        "Slither is not installed. Install slither-analyzer, or add the slither CLI to PATH. Other detectors still run.",
                    )
                log.info("slither python api path=%s mode=%s", path, mode)
                return _run_api(path, selected, timeout)
            argv = _cli_argv(tool_path("slither"), path, selected, extra)
            log.info("slither cli %s", " ".join(argv))
            # Run from the target directory so solc remaps and foundry configs resolve.
            cwd = path if os.path.isdir(path) else str(Path(path).parent)
            proc = run_tool(argv, cwd, timeout)
            stdout = decode(proc.stdout)
            stderr = decode(proc.stderr)
            return {
                "stdout": stdout,
                "stderr": stderr,
                "log": stderr[-8000:],
                "exit_code": proc.returncode,
                "command": argv,
                "detectors_failed": _failed_from_log(stderr),
                "invocation": "cli",
            }
        finally:
            cleanup()

    def parse_results(self, raw) -> list:
        if not isinstance(raw, dict):
            raise ToolFailed("bad_raw", "Slither raw result was not a dict")
        payload = raw.get("payload")
        if payload is None:
            payload = _load_json_payload(raw.get("stdout") or "")
        if payload is None:
            stderr = (raw.get("stderr") or "").strip()
            code = raw.get("exit_code")
            # A clean project can exit 0 with empty output only when solc failed.
            if code in (0, None) and not (raw.get("stdout") or "").strip():
                return []
            hint = stderr.splitlines()[-1] if stderr else "no JSON on stdout"
            raise ToolFailed("slither_failed", f"exit {code}: {hint[:300]}")
        detectors = _detector_list(payload)
        failed = list(raw.get("detectors_failed") or [])
        if isinstance(payload, dict):
            for item in payload.get("api_failures") or []:
                name = item.get("detector") if isinstance(item, dict) else str(item)
                if name and name not in failed:
                    failed.append(str(name))
        for name in _failed_from_log(raw.get("stderr") or ""):
            if name not in failed:
                failed.append(name)
        raw["detectors_failed"] = failed
        if not detectors and raw.get("exit_code") not in (0, None) and not failed:
            stderr = (raw.get("stderr") or "").strip()
            if stderr and "success" not in str(payload).lower():
                # JSON existed but described an error object.
                if isinstance(payload, dict) and payload.get("success") is False and not detectors:
                    message = payload.get("error") or stderr.splitlines()[-1]
                    raise ToolFailed("slither_failed", str(message)[:300])
        return [item for item in detectors if isinstance(item, dict)]

    def normalize_to_report(self, parsed, ctx: ScanContext) -> list[Finding]:
        findings = []
        for item in parsed:
            check = str(item.get("check") or item.get("detector") or "slither").strip()
            impact = str(item.get("impact") or "")
            confidence = str(item.get("confidence") or "")
            description = str(item.get("description") or item.get("markdown") or "").strip()
            elements = item.get("elements") or []
            location = _location(elements)
            severity = _map_severity(check, impact)
            asset = location.get("file") or ctx.target
            where = _where(location)
            title = check + (" in " + where if where else "")
            snippet = _snippet(description, elements)
            recommendation = _recommendation(item, check)
            findings.append(
                Finding(
                    title=title[:180],
                    description=description[:4000] or f"Slither detector {check} reported a candidate issue.",
                    severity_claimed=severity,
                    steps_to_reproduce=_steps(check, location, description),
                    impact=_impact_text(severity, impact, check),
                    proof_of_concept=snippet[:2000],
                    affected_assets=[asset] if asset else [],
                    recommendation=recommendation,
                    detector_id=check,
                    plugin_id=self.plugin_id,
                    confidence=confidence.lower(),
                    impact_score=impact.lower(),
                    location=location,
                    evidence_snippet=snippet[:1200],
                )
            )
        return findings

    def _status(self, raw, findings, failed) -> str:
        if not isinstance(raw, dict):
            return "failed"
        exit_code = raw.get("exit_code")
        # Slither uses a non-zero exit when it found issues. That is success.
        if findings and failed:
            return "partial"
        if findings:
            return "ok"
        if failed:
            return "partial" if exit_code in (0, None) else "failed"
        if exit_code not in (0, None):
            return "failed"
        return "ok"

    def _detail(self, raw, findings) -> str:
        if not isinstance(raw, dict):
            return super()._detail(raw, findings)
        failed = raw.get("detectors_failed") or []
        invocation = raw.get("invocation") or "cli"
        base = f"{invocation}: {len(findings)} candidate(s)"
        if failed:
            base += "; failed detectors: " + ", ".join(failed)
        if not findings and raw.get("exit_code") not in (0, None) and raw.get("stderr"):
            tail = str(raw["stderr"]).strip().splitlines()[-1]
            return base + "; " + tail[:240]
        return base

    def _detector_lists(self, raw, findings):
        ran = sorted({item.detector_id for item in findings if item.detector_id})
        failed = []
        if isinstance(raw, dict):
            failed = [str(item) for item in raw.get("detectors_failed") or []]
            # Detectors that were selected but neither reported nor crashed are not listed.
            # Record the ones that did run by also reading the JSON check names already in `ran`.
        return ran, failed


def _materialize(ctx: ScanContext) -> tuple[str, callable]:
    if ctx.source_text and ctx.source_text.strip():
        folder = tempfile.TemporaryDirectory(prefix="genbounty-slither-")
        path = os.path.join(folder.name, "Target.sol")
        Path(path).write_text(ctx.source_text, encoding="utf-8")
        return path, folder.cleanup
    target = ctx.target
    if not target or not os.path.exists(target):
        raise ToolFailed("missing_source", "Slither needs a Solidity file, a directory, or source text")
    return target, lambda: None


def _selected_detectors(mode: str) -> list[str] | None:
    text = (mode or "high").strip()
    if text.lower() == "all":
        return None
    if text.lower() == "high":
        return list(HIGH_DETECTORS)
    parts = [part.strip() for part in text.split(",") if part.strip()]
    if not parts:
        return list(HIGH_DETECTORS)
    return parts


def _sanitize_args(args: list[str]) -> list[str]:
    cleaned = []
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg == "--json":
            skip_next = True
            continue
        if any(ch in arg for ch in "\n\r;&|`$"):
            continue
        cleaned.append(str(arg))
    return cleaned


def _cli_argv(binary: str, path: str, selected: list[str] | None, extra: list[str]) -> list[str]:
    argv = [binary, path]
    if selected:
        argv.extend(["--detect", ",".join(selected)])
    argv.extend(extra)
    argv.extend(["--json", "-"])
    return argv


def _api_importable() -> bool:
    try:
        from slither.slither import Slither  # noqa: F401
    except Exception:
        return False
    return True


def _run_api(path: str, selected: list[str] | None, timeout: int) -> dict:
    # The Python API has no uniform timeout. The caller still bounds the scan
    # by not using the API unless the CLI is missing or use_api was requested.
    del timeout
    from slither.slither import Slither

    try:
        analyzer = Slither(path)
    except Exception as exc:
        raise ToolFailed("slither_api", str(exc)[:400]) from exc
    results = []
    failed = []
    ran = []
    for detector in getattr(analyzer, "detectors", []) or []:
        name = str(getattr(detector, "ARGUMENT", "") or getattr(detector, "name", ""))
        if selected is not None and name not in selected:
            continue
        ran.append(name)
        try:
            found = detector.detect() or []
        except Exception as exc:
            failed.append(name or type(exc).__name__)
            log.warning("slither detector %s failed: %s", name, exc)
            continue
        for item in found:
            if isinstance(item, dict):
                item.setdefault("check", name)
                results.append(item)
    return {
        "payload": {"success": True, "results": {"detectors": results}},
        "stdout": "",
        "stderr": "",
        "log": "",
        "exit_code": 0,
        "command": ["slither-python-api", path],
        "detectors_failed": failed,
        "detectors_ran_api": ran,
        "invocation": "python-api",
    }


def _load_json_payload(stdout: str):
    text = (stdout or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    # Some solc banners leak ahead of the JSON object.
    start = text.find("{")
    end = text.rfind("}")
    if start >= 0 and end > start:
        try:
            return json.loads(text[start : end + 1])
        except json.JSONDecodeError:
            return None
    return None


def _detector_list(payload) -> list:
    if isinstance(payload, list):
        return payload
    if not isinstance(payload, dict):
        return []
    results = payload.get("results")
    if isinstance(results, dict) and isinstance(results.get("detectors"), list):
        return results["detectors"]
    if isinstance(payload.get("detectors"), list):
        return payload["detectors"]
    return []


def _failed_from_log(stderr: str) -> list[str]:
    found = []
    for match in _DETECTOR_ERROR.finditer(stderr or ""):
        name = match.group(1)
        if name not in found:
            found.append(name)
    return found


def _location(elements) -> dict:
    for element in elements or []:
        if not isinstance(element, dict):
            continue
        mapping = element.get("source_mapping") or {}
        lines = mapping.get("lines") or []
        parent = (element.get("type_specific_fields") or {}).get("parent") or {}
        contract = ""
        if isinstance(parent, dict):
            contract = str(parent.get("name") or "")
        function = ""
        if element.get("type") == "function":
            function = str(element.get("name") or "")
        return {
            "file": str(mapping.get("filename_relative") or mapping.get("filename_absolute") or ""),
            "line": int(lines[0]) if lines else None,
            "contract": contract,
            "function": function,
        }
    return {"file": "", "line": None, "contract": "", "function": ""}


def _where(location: dict) -> str:
    parts = [part for part in (location.get("contract"), location.get("function")) if part]
    return ".".join(parts)


def _map_severity(check: str, impact: str) -> str:
    if check in CRITICAL_CHECKS and normalize_severity(impact, "") in ("high", "critical", ""):
        if str(impact or "").lower() in ("high", "critical", ""):
            return "critical"
    mapped = IMPACT_TO_SEVERITY.get(str(impact or "").strip().lower())
    if mapped:
        return mapped
    return "informational"


def _snippet(description: str, elements) -> str:
    if description:
        return description[:1200]
    for element in elements or []:
        if isinstance(element, dict) and element.get("name"):
            return str(element.get("name"))
    return ""


def _steps(check: str, location: dict, description: str) -> str:
    place = location.get("file") or "the contract"
    line = location.get("line")
    where = place + (f":{line}" if line else "")
    return (
        f"1. Open {where}.\n"
        f"2. Review the Slither detector `{check}`.\n"
        f"3. Confirm the candidate against the source before submitting it to GenLayer.\n"
        f"4. Detector note: {description[:500]}"
    )


def _impact_text(severity: str, impact: str, check: str) -> str:
    return (
        f"Slither impact `{impact or 'unspecified'}` on `{check}`, mapped to claimed severity `{severity}`. "
        "This is a candidate. GenLayer decides validity, scope, and payout."
    )


def _recommendation(item: dict, check: str) -> str:
    wiki = item.get("wiki") or item.get("additional_fields") or {}
    if isinstance(wiki, dict):
        text = wiki.get("recommendation") or wiki.get("description") or ""
        if text:
            return str(text)[:1000]
    return f"Review the `{check}` path and add the guard or ordering Slither describes. Do not treat this text as a fix approval."

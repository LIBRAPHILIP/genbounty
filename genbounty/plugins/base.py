"""Plugin interface. New detectors subclass this and register themselves."""

from __future__ import annotations

import logging

from genbounty.models import Finding, PluginRun, ScanContext


log = logging.getLogger("genbounty.plugin")


class PluginError(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(detail or code)
        self.code = code
        self.detail = detail or code


class ToolMissing(PluginError):
    pass


class ToolTimeout(PluginError):
    pass


class ToolFailed(PluginError):
    pass


class BaseDetectorPlugin:
    """Standard detector contract.

    Subclasses implement run, parse_results, normalize_to_report, and
    get_metadata. execute() is the template: a crashed detector becomes a
    PluginRun and does not abort the rest of the scan.
    """

    plugin_id = "base"
    kinds = frozenset()

    def get_metadata(self) -> dict:
        return {
            "id": self.plugin_id,
            "name": self.plugin_id,
            "kind": "detector",
            "judges": False,
            "kinds": sorted(self.kinds),
        }

    def supports(self, ctx: ScanContext) -> bool:
        return ctx.kind in self.kinds

    def run(self, ctx: ScanContext):
        raise NotImplementedError

    def parse_results(self, raw) -> list:
        raise NotImplementedError

    def normalize_to_report(self, parsed, ctx: ScanContext) -> list[Finding]:
        raise NotImplementedError

    def execute(self, ctx: ScanContext) -> PluginRun:
        meta = self.get_metadata()
        log.info("detector start %s", meta.get("id"))
        try:
            raw = self.run(ctx)
        except ToolMissing as exc:
            log.warning("detector skipped %s: %s", self.plugin_id, exc.detail)
            return PluginRun(self.plugin_id, "skipped", exc.detail)
        except ToolTimeout as exc:
            log.warning("detector timeout %s: %s", self.plugin_id, exc.detail)
            return PluginRun(self.plugin_id, "failed", "timeout: " + exc.detail)
        except PluginError as exc:
            log.warning("detector failed %s: %s", self.plugin_id, exc.detail)
            return PluginRun(self.plugin_id, "failed", exc.detail)
        except Exception as exc:
            log.exception("detector crashed %s", self.plugin_id)
            return PluginRun(self.plugin_id, "failed", type(exc).__name__ + ": " + str(exc)[:400])
        try:
            parsed = self.parse_results(raw)
            findings = self.normalize_to_report(parsed, ctx)
        except Exception as exc:
            log.exception("detector parse failed %s", self.plugin_id)
            return PluginRun(
                self.plugin_id,
                "failed",
                "parse_error: " + str(exc)[:400],
                log=_raw_log(raw),
                command=_raw_command(raw),
            )
        hook = self._hook(ctx)
        if hook is not None:
            findings = list(hook(findings))
        ran, failed = self._detector_lists(raw, findings)
        status = self._status(raw, findings, failed)
        log.info("detector done %s status=%s findings=%s", self.plugin_id, status, len(findings))
        return PluginRun(
            self.plugin_id,
            status,
            self._detail(raw, findings),
            findings=findings,
            detectors_ran=ran,
            detectors_failed=failed,
            log=_raw_log(raw),
            command=_raw_command(raw),
        )

    def _hook(self, ctx: ScanContext):
        own = getattr(self, "post_process", None)
        return own or ctx.post_process

    def _detector_lists(self, raw, findings: list[Finding]) -> tuple[list[str], list[str]]:
        ran = sorted({item.detector_id for item in findings if item.detector_id})
        failed = []
        if isinstance(raw, dict):
            failed = [str(item) for item in raw.get("detectors_failed") or []]
        return ran, failed

    def _status(self, raw, findings, failed) -> str:
        if failed and findings:
            return "partial"
        if failed and not findings:
            return "failed"
        return "ok"

    def _detail(self, raw, findings) -> str:
        if isinstance(raw, dict) and raw.get("detail"):
            return str(raw["detail"])
        return f"{len(findings)} candidate finding(s)"


def _raw_log(raw) -> str:
    if isinstance(raw, dict):
        return str(raw.get("log") or raw.get("stderr") or "")[:8000]
    return ""


def _raw_command(raw) -> list[str]:
    if isinstance(raw, dict) and isinstance(raw.get("command"), list):
        return [str(part) for part in raw["command"]]
    return []

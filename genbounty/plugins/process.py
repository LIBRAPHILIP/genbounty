"""Subprocess helper for wrapped security tools. No shell interpolation."""

from __future__ import annotations

import shutil
import subprocess

from genbounty.plugins.base import ToolFailed, ToolMissing, ToolTimeout


def tool_path(name: str) -> str | None:
    return shutil.which(name)


def run_tool(argv: list[str], cwd: str | None, timeout: int) -> subprocess.CompletedProcess:
    if not argv:
        raise ToolFailed("empty_command", "no command")
    try:
        return subprocess.run(
            argv,
            cwd=cwd,
            capture_output=True,
            timeout=max(1, int(timeout)),
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ToolTimeout("timeout", f"{argv[0]} exceeded {timeout}s") from exc
    except FileNotFoundError as exc:
        raise ToolMissing("missing", f"{argv[0]} is not installed") from exc
    except OSError as exc:
        raise ToolFailed("os_error", str(exc)[:300]) from exc


def decode(data: bytes | None) -> str:
    return (data or b"").decode("utf-8", errors="replace")

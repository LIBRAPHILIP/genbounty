"""Plugin registry. Importing a plugin module registers its class."""

from __future__ import annotations

from genbounty.plugins.base import BaseDetectorPlugin


REGISTRY: dict[str, type[BaseDetectorPlugin]] = {}
_DISCOVERED = False


def register(cls: type[BaseDetectorPlugin]):
    plugin_id = getattr(cls, "plugin_id", "")
    if not plugin_id or plugin_id == "base":
        raise ValueError("plugin_id required")
    REGISTRY[plugin_id] = cls
    return cls


def discover() -> dict[str, type[BaseDetectorPlugin]]:
    global _DISCOVERED
    if _DISCOVERED:
        return REGISTRY
    # Imports are the discovery mechanism. Each module calls register.
    from genbounty.plugins import (  # noqa: F401
        aderyn,
        fuzz,
        headers,
        mythril,
        nuclei,
        patterns,
        recon,
        semgrep,
        sensitive,
        slither,
        token,
        zap,
    )

    _DISCOVERED = True
    return REGISTRY


def plugin_ids() -> list[str]:
    return sorted(discover())


def create(plugin_id: str, **kwargs) -> BaseDetectorPlugin:
    discover()
    if plugin_id not in REGISTRY:
        raise KeyError(plugin_id)
    return REGISTRY[plugin_id](**kwargs)


def create_many(plugin_ids_wanted: list[str] | None, **kwargs) -> list[BaseDetectorPlugin]:
    discover()
    if not plugin_ids_wanted:
        return [REGISTRY[key]() for key in sorted(REGISTRY)]
    missing = [key for key in plugin_ids_wanted if key not in REGISTRY]
    if missing:
        raise KeyError("unknown plugin: " + ", ".join(missing))
    return [REGISTRY[key](**kwargs) for key in plugin_ids_wanted]


def metadata() -> list[dict]:
    return [create(key).get_metadata() for key in plugin_ids()]

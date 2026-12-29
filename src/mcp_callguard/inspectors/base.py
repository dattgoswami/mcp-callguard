"""Inspector protocol and registry.

An inspector examines one MCPEvent and returns Findings. It never blocks
traffic itself — the engine merges findings into a Verdict according to the
policy mode. Inspectors may also *transform* content by attaching a
replacement value via ``Finding.metadata["replacement"]`` keyed to
``Finding.location`` (used for redaction).

Custom inspectors: subclass Inspector, register with ``@register("name")``,
and enable via the policy's ``inspectors:`` block. Third-party packages can
register through the ``mcp_callguard.inspectors`` entry-point group.
"""

from __future__ import annotations

from typing import Any, Callable, Iterable

from ..session import SessionState
from ..types import Finding, MCPEvent

__all__ = ["Inspector", "register", "create_inspectors", "available_inspectors"]


class Inspector:
    """Base class. Subclasses set ``name`` and implement ``inspect``."""

    name = "inspector"
    #: If True the inspector runs even when the event carries no strings
    #: (e.g. rate limiting cares about the call itself, not its content).
    default_enabled = True

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config = config or {}

    def inspect(self, event: MCPEvent, session: SessionState) -> Iterable[Finding]:
        raise NotImplementedError

    # -- helpers -----------------------------------------------------------
    def opt(self, key: str, default: Any = None) -> Any:
        return self.config.get(key, default)


_REGISTRY: dict[str, type[Inspector]] = {}
_ENTRY_POINTS_LOADED = False


def register(name: str) -> Callable[[type[Inspector]], type[Inspector]]:
    def decorator(cls: type[Inspector]) -> type[Inspector]:
        cls.name = name
        _REGISTRY[name] = cls
        return cls

    return decorator


def _load_entry_points() -> None:
    global _ENTRY_POINTS_LOADED
    if _ENTRY_POINTS_LOADED:
        return
    _ENTRY_POINTS_LOADED = True
    try:
        from importlib.metadata import entry_points

        for ep in entry_points(group="mcp_callguard.inspectors"):
            cls = ep.load()
            _REGISTRY.setdefault(ep.name, cls)
    except Exception:  # pragma: no cover - never let plugin discovery break the firewall
        pass


def available_inspectors() -> dict[str, type[Inspector]]:
    from . import _builtin  # noqa: F401  (side effect: registers built-ins)

    _load_entry_points()
    return dict(_REGISTRY)


def create_inspectors(policy_inspectors: dict[str, dict[str, Any]]) -> list[Inspector]:
    """Instantiate all enabled inspectors for a policy.

    Built-ins run with defaults unless disabled; unknown names raise so a
    typo'd policy fails loudly at load time rather than silently not scanning.
    """
    registry = available_inspectors()
    unknown = [n for n in policy_inspectors if n not in registry]
    if unknown:
        raise ValueError(
            f"unknown inspector(s) in policy: {unknown}; available: {sorted(registry)}"
        )
    instances: list[Inspector] = []
    for name, cls in registry.items():
        cfg = policy_inspectors.get(name, {})
        enabled = cfg.get("enabled", cls.default_enabled)
        if enabled:
            instances.append(cls(cfg))
    return instances

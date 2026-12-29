"""Rate limiting for tool calls: per-tool and per-session sliding windows.

Runaway agent loops (or a compromised agent bulk-exfiltrating via a tool)
show up as call-rate anomalies long before anything else. Limits use
``"N/second"``, ``"N/minute"``, ``"N/hour"`` strings.
"""

from __future__ import annotations

import re
from typing import Iterable

from ..jsonrpc import METHOD_TOOLS_CALL
from ..session import SessionState
from ..types import Action, Finding, MCPEvent, Severity
from .base import Inspector, register

_RATE = re.compile(r"^\s*(\d+)\s*/\s*(second|sec|s|minute|min|m|hour|hr|h)\s*$")
_SECONDS = {"second": 1, "sec": 1, "s": 1, "minute": 60, "min": 60, "m": 60, "hour": 3600, "hr": 3600, "h": 3600}


def parse_rate(spec: str) -> tuple[int, float]:
    """'30/minute' -> (30, 60.0). Raises ValueError on bad specs."""
    match = _RATE.match(spec)
    if not match:
        raise ValueError(f"invalid rate {spec!r} (expected e.g. '30/minute')")
    return int(match.group(1)), float(_SECONDS[match.group(2)])


@register("rate_limit")
class RateLimitInspector(Inspector):
    """Options: per_tool ('30/minute'), per_session ('300/hour'),
    max_calls_per_session (int), action (deny|warn)."""

    default_enabled = False  # teams opt in with limits that fit their agents

    def inspect(self, event: MCPEvent, session: SessionState) -> Iterable[Finding]:
        if not event.is_request or event.method != METHOD_TOOLS_CALL:
            return
        action = Action(self.opt("action", "deny"))
        session.tool_calls += 1

        max_calls = self.opt("max_calls_per_session")
        if max_calls is not None and session.tool_calls > int(max_calls):
            yield Finding(
                inspector=self.name,
                category="session_budget",
                severity=Severity.MEDIUM,
                action=action,
                message=f"session exceeded {max_calls} total tool calls",
                metadata={"calls": session.tool_calls},
            )
            return

        checks = []
        if self.opt("per_tool"):
            checks.append((f"tool:{event.tool or event.method}", str(self.opt("per_tool")), "per-tool"))
        if self.opt("per_session"):
            checks.append(("session", str(self.opt("per_session")), "per-session"))

        for counter, spec, label in checks:
            limit, window = parse_rate(spec)
            rw = session.windows[counter]
            rw.hit(event.timestamp)
            count = rw.count(window, now=event.timestamp)
            if count > limit:
                yield Finding(
                    inspector=self.name,
                    category="rate_limit",
                    severity=Severity.MEDIUM,
                    action=action,
                    message=f"{label} rate limit exceeded ({count} > {spec})",
                    metadata={"counter": counter, "limit": spec, "count": count},
                )

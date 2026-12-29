"""Message size limits.

Oversized tool results are a context-flooding vector (drown the system
prompt, push guardrails out of the window) and oversized requests are a
cheap DoS on downstream servers. Size is measured on the serialized message.
"""

from __future__ import annotations

import json
from typing import Iterable

from ..session import SessionState
from ..types import Action, Finding, MCPEvent, Severity
from .base import Inspector, register

DEFAULT_MAX_REQUEST = 1 * 1024 * 1024   # 1 MiB
DEFAULT_MAX_RESPONSE = 4 * 1024 * 1024  # 4 MiB


@register("limits")
class LimitsInspector(Inspector):
    """Options: max_request_bytes, max_response_bytes, action (deny|warn)."""

    def inspect(self, event: MCPEvent, session: SessionState) -> Iterable[Finding]:
        action = Action(self.opt("action", "deny"))
        limit = (
            int(self.opt("max_request_bytes", DEFAULT_MAX_REQUEST))
            if event.is_request
            else int(self.opt("max_response_bytes", DEFAULT_MAX_RESPONSE))
        )
        if limit <= 0:  # 0 disables the check for that direction
            return
        size = len(json.dumps(event.message, ensure_ascii=False).encode("utf-8"))
        if size > limit:
            yield Finding(
                inspector=self.name,
                category="size_limit",
                severity=Severity.MEDIUM,
                action=action,
                message=f"{event.direction.value} of {size} bytes exceeds limit of {limit}",
                metadata={"size": size, "limit": limit},
            )

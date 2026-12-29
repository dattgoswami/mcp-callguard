"""Core data types shared across the firewall.

Everything here is stdlib-only (dataclasses + enums) on purpose: these types
cross the boundary into user code (custom inspectors, approval providers,
framework integrations) and must not drag in pydantic or any other dependency
that could conflict with an agent framework's pins.
"""

from __future__ import annotations

import enum
import time
import uuid
from dataclasses import dataclass, field
from typing import Any


class Direction(str, enum.Enum):
    """Which way a message is flowing through the firewall."""

    #: Agent/client -> MCP server (requests: tools/call, resources/read, ...)
    REQUEST = "request"
    #: MCP server -> agent/client (results, notifications, sampling requests)
    RESPONSE = "response"


class Action(str, enum.Enum):
    """What the firewall decided to do with a message.

    Ordering matters: later entries take precedence when verdicts merge.
    """

    ALLOW = "allow"
    #: Allow, but record a warning finding in the audit log.
    WARN = "warn"
    #: Allow a transformed copy of the message (e.g. secrets masked).
    REDACT = "redact"
    #: Park the message until a human/automated approval decision arrives.
    REQUIRE_APPROVAL = "require_approval"
    DENY = "deny"

    @property
    def rank(self) -> int:
        return _ACTION_RANK[self]


_ACTION_RANK = {
    Action.ALLOW: 0,
    Action.WARN: 1,
    Action.REDACT: 2,
    Action.REQUIRE_APPROVAL: 3,
    Action.DENY: 4,
}


class Severity(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Finding:
    """One thing an inspector noticed about a message.

    Findings are evidence; the engine turns them into a Verdict using the
    policy (an inspector never blocks anything by itself).
    """

    inspector: str
    category: str
    message: str
    severity: Severity = Severity.MEDIUM
    action: Action = Action.WARN
    #: Dotted path into the payload where the issue sits (best effort),
    #: e.g. "params.arguments.url" or "result.content[0].text".
    location: str | None = None
    #: Redacted snippet of the offending content, safe to log.
    evidence: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "inspector": self.inspector,
            "category": self.category,
            "message": self.message,
            "severity": self.severity.value,
            "action": self.action.value,
            "location": self.location,
            "evidence": self.evidence,
            "metadata": self.metadata,
        }


@dataclass
class Verdict:
    """The engine's final decision for one message."""

    action: Action
    findings: list[Finding] = field(default_factory=list)
    #: When action is REDACT, the transformed JSON-RPC message to forward
    #: instead of the original.
    transformed_message: dict[str, Any] | None = None
    #: Human-readable one-liner for deny/approval messages shown to the model.
    reason: str | None = None

    @property
    def allowed(self) -> bool:
        return self.action in (Action.ALLOW, Action.WARN, Action.REDACT)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action.value,
            "reason": self.reason,
            "findings": [f.to_dict() for f in self.findings],
            "transformed": self.transformed_message is not None,
        }


@dataclass
class MCPEvent:
    """Canonical view of one MCP JSON-RPC message plus routing context.

    Inspectors operate on this instead of raw JSON so the same policy applies
    identically across stdio, HTTP, and embedded integrations.
    """

    direction: Direction
    #: Raw JSON-RPC message (request, response, or notification).
    message: dict[str, Any]
    #: Logical MCP server name this traffic belongs to (from config/route).
    server: str = "default"
    session_id: str = "default"
    #: JSON-RPC method. For responses this is back-filled from the request id
    #: by the proxy layer (responses don't carry a method on the wire).
    method: str | None = None
    #: Tool name for tools/call traffic (requests and their responses).
    tool: str | None = None
    timestamp: float = field(default_factory=time.time)
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def is_request(self) -> bool:
        return self.direction is Direction.REQUEST

    @property
    def params(self) -> dict[str, Any]:
        params = self.message.get("params")
        return params if isinstance(params, dict) else {}

    @property
    def result(self) -> dict[str, Any]:
        result = self.message.get("result")
        return result if isinstance(result, dict) else {}

    @property
    def tool_arguments(self) -> dict[str, Any]:
        args = self.params.get("arguments")
        return args if isinstance(args, dict) else {}

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "direction": self.direction.value,
            "server": self.server,
            "session_id": self.session_id,
            "method": self.method,
            "tool": self.tool,
        }

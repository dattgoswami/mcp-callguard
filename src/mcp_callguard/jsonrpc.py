"""Minimal JSON-RPC 2.0 / MCP wire helpers.

MCP messages are JSON-RPC 2.0. We only need enough protocol awareness to:
  * classify a raw dict as request / response / notification,
  * extract the method and tool name,
  * synthesize error and blocked-tool responses when the firewall denies
    something,
  * walk/replace every string in a payload (for scanning and redaction).
"""

from __future__ import annotations

import json
from typing import Any, Callable, Iterator

# Application-defined error codes, deliberately identical to ferrum-gateway's
# MCP governance codes so a firewall verdict looks the same to clients no
# matter which layer produced it (see ferrum-gateway-mcp/src/jsonrpc.rs).
CODE_POLICY_DENIED = -32001
CODE_APPROVAL_REQUIRED = -32002
CODE_PROTECTED_PATH = -32003
CODE_UPSTREAM_UNAVAILABLE = -32004
CODE_INVALID_REQUEST = -32600

FIREWALL_DENIED_CODE = CODE_POLICY_DENIED

# MCP methods that flow client -> server.
METHOD_TOOLS_LIST = "tools/list"
METHOD_TOOLS_CALL = "tools/call"
METHOD_RESOURCES_READ = "resources/read"
METHOD_RESOURCES_LIST = "resources/list"
METHOD_PROMPTS_GET = "prompts/get"
METHOD_PROMPTS_LIST = "prompts/list"
METHOD_INITIALIZE = "initialize"
# Server -> client request (server asks the client's LLM to sample).
METHOD_SAMPLING_CREATE = "sampling/createMessage"
METHOD_ELICITATION_CREATE = "elicitation/create"


def parse_line(line: bytes | str) -> dict[str, Any] | None:
    """Parse one newline-delimited JSON-RPC message; None if not valid JSON."""
    if isinstance(line, bytes):
        line = line.decode("utf-8", errors="replace")
    line = line.strip()
    if not line:
        return None
    try:
        msg = json.loads(line)
    except json.JSONDecodeError:
        return None
    return msg if isinstance(msg, dict) else None


def dump_line(message: dict[str, Any]) -> bytes:
    return (json.dumps(message, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


def is_request(message: dict[str, Any]) -> bool:
    return "method" in message and "id" in message


def is_notification(message: dict[str, Any]) -> bool:
    return "method" in message and "id" not in message


def is_response(message: dict[str, Any]) -> bool:
    return "method" not in message and ("result" in message or "error" in message)


def method_of(message: dict[str, Any]) -> str | None:
    method = message.get("method")
    return method if isinstance(method, str) else None


def tool_name_of(message: dict[str, Any]) -> str | None:
    """Tool name for a tools/call request."""
    if method_of(message) != METHOD_TOOLS_CALL:
        return None
    params = message.get("params")
    if isinstance(params, dict):
        name = params.get("name")
        if isinstance(name, str):
            return name
    return None


def error_response(request_id: Any, message: str, code: int = FIREWALL_DENIED_CODE) -> dict[str, Any]:
    """A JSON-RPC error response for a denied request."""
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message, "data": {"source": "mcp-callguard"}},
    }


def blocked_tool_response(request_id: Any, reason: str) -> dict[str, Any]:
    """A successful tools/call result flagged isError.

    Most MCP clients surface tool execution errors to the model far better
    than JSON-RPC protocol errors, so for blocked tools/call requests we
    default to this shape: the model sees *why* it was blocked and can adapt
    (ask the user, try an allowed tool) instead of the client crashing the
    session.
    """
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {
            "content": [
                {
                    "type": "text",
                    "text": f"Blocked by MCP Callguard: {reason}",
                }
            ],
            "isError": True,
        },
    }


def iter_strings(payload: Any, path: str = "") -> Iterator[tuple[str, str]]:
    """Yield (dotted_path, value) for every string in a nested payload."""
    if isinstance(payload, str):
        yield path or "$", payload
    elif isinstance(payload, dict):
        for key, value in payload.items():
            child = f"{path}.{key}" if path else str(key)
            yield from iter_strings(value, child)
    elif isinstance(payload, list):
        for index, value in enumerate(payload):
            yield from iter_strings(value, f"{path}[{index}]")


def map_strings(payload: Any, fn: Callable[[str, str], str], path: str = "") -> Any:
    """Return a copy of payload with every string mapped through fn(path, s)."""
    if isinstance(payload, str):
        return fn(path or "$", payload)
    if isinstance(payload, dict):
        return {
            key: map_strings(value, fn, f"{path}.{key}" if path else str(key))
            for key, value in payload.items()
        }
    if isinstance(payload, list):
        return [map_strings(value, fn, f"{path}[{index}]") for index, value in enumerate(payload)]
    return payload

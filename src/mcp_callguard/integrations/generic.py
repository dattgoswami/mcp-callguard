"""Guard any plain Python tool function — no MCP required.

Most agent frameworks (LangChain, OpenAI Agents SDK, CrewAI, smolagents,
custom loops) ultimately call a Python function with keyword arguments and
feed its string/JSON result back to the model. That's exactly the surface
the firewall inspects, so one decorator covers all of them:

    from mcp_callguard import Firewall
    from mcp_callguard.integrations import guard_tool, ToolBlockedError

    fw = Firewall.from_file("policy.yaml")

    @guard_tool(fw, server="local")
    def send_email(to: str, body: str) -> str:
        ...

    # or wrap an existing tool object's function:
    safe_fn = guard_tool(fw, server="local", name="web_search")(search_fn)

On deny the wrapper raises ToolBlockedError by default, or returns the
block message as the tool result with ``on_deny="result"`` (friendlier for
frameworks that surface tool errors to the model).
"""

from __future__ import annotations

import functools
import inspect
import json
import uuid
from typing import Any, Callable

from ..firewall import Firewall
from ..types import Verdict


class ToolBlockedError(RuntimeError):
    def __init__(self, verdict: Verdict, tool: str) -> None:
        super().__init__(f"tool {tool!r} blocked by MCP Callguard: {verdict.reason or 'policy'}")
        self.verdict = verdict
        self.tool = tool


def _request_message(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": f"guard-{uuid.uuid4().hex[:8]}",
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }


def _response_message(request_id: Any, result_text: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {"content": [{"type": "text", "text": result_text}]},
    }


def _result_to_text(result: Any) -> str:
    if isinstance(result, str):
        return result
    try:
        return json.dumps(result, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(result)


def _serializable_args(args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = {f"arg{i}": a for i, a in enumerate(args)}
    merged.update(kwargs)
    try:
        json.dumps(merged)
        return merged
    except (TypeError, ValueError):
        return {k: str(v) for k, v in merged.items()}


def guard_tool(
    firewall: Firewall,
    *,
    server: str = "default",
    session_id: str = "embedded",
    name: str | None = None,
    on_deny: str = "raise",  # raise | result
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator/wrapper enforcing firewall policy around a tool callable."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        tool_name = name or getattr(fn, "__name__", "tool")

        def _check_request(args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[dict[str, Any], Verdict]:
            message = _request_message(tool_name, _serializable_args(args, kwargs))
            verdict = firewall.check(
                message, direction="request", server=server,
                session_id=session_id, tool=tool_name,
            )
            return message, verdict

        def _check_result(request_id: Any, result: Any) -> Any:
            text = _result_to_text(result)
            verdict = firewall.check(
                _response_message(request_id, text), direction="response",
                server=server, session_id=session_id,
                method="tools/call", tool=tool_name,
            )
            if not verdict.allowed:
                return _denied(verdict)
            if verdict.transformed_message is not None:
                redacted = verdict.transformed_message["result"]["content"][0]["text"]
                return redacted if isinstance(result, str) else redacted
            return result

        def _denied(verdict: Verdict) -> Any:
            if on_deny == "result":
                return f"Blocked by MCP Callguard: {verdict.reason or 'policy'}"
            raise ToolBlockedError(verdict, tool_name)

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                message, verdict = _check_request(args, kwargs)
                event = firewall.make_event(
                    message, direction="request", server=server,
                    session_id=session_id, tool=tool_name,
                )
                verdict = await firewall.resolve_approval(event, verdict)
                if not verdict.allowed:
                    return _denied(verdict)
                result = await fn(*args, **kwargs)
                return _check_result(message["id"], result)

            return async_wrapper

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            message, verdict = _check_request(args, kwargs)
            if not verdict.allowed:
                # sync path can't wait on interactive approvals: fail closed
                return _denied(verdict)
            result = fn(*args, **kwargs)
            return _check_result(message["id"], result)

        return wrapper

    return decorator

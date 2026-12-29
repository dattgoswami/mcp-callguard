"""Guard an official ``mcp`` python-SDK ClientSession.

For agents that use the MCP SDK directly (or frameworks built on it), wrap
the session once and every list_tools/call_tool flows through the firewall:

    from mcp import ClientSession
    from mcp_callguard import Firewall
    from mcp_callguard.integrations import guard_client_session

    fw = Firewall.from_file("policy.yaml")
    async with ClientSession(read, write) as session:
        guarded = guard_client_session(session, fw, server="github")
        tools = await guarded.list_tools()      # filtered + integrity-pinned
        result = await guarded.call_tool("get_issue", {"id": 42})

The wrapper only depends on the SDK at call time (lazy imports), so this
module is importable without ``mcp`` installed.
"""

from __future__ import annotations

import uuid
from typing import Any

from ..firewall import Firewall
from ..types import Direction
from .generic import ToolBlockedError


class GuardedClientSession:
    """Duck-typed proxy over mcp.ClientSession; unknown attrs pass through."""

    def __init__(
        self,
        session: Any,
        firewall: Firewall,
        *,
        server: str = "default",
        session_id: str | None = None,
        on_deny: str = "result",  # result | raise
    ) -> None:
        self._session = session
        self._firewall = firewall
        self._server = server
        self._session_id = session_id or f"mcp-{uuid.uuid4().hex[:8]}"
        self._on_deny = on_deny

    def __getattr__(self, item: str) -> Any:
        return getattr(self._session, item)

    # ------------------------------------------------------------------
    async def list_tools(self, *args: Any, **kwargs: Any) -> Any:
        result = await self._session.list_tools(*args, **kwargs)
        message = {
            "jsonrpc": "2.0",
            "id": f"lt-{uuid.uuid4().hex[:8]}",
            "result": result.model_dump(mode="json", by_alias=True, exclude_none=True),
        }
        verdict = await self._firewall.decide(
            message, direction=Direction.RESPONSE, server=self._server,
            session_id=self._session_id, method="tools/list",
        )
        if not verdict.allowed:
            raise ToolBlockedError(verdict, "tools/list")
        if verdict.transformed_message is not None:
            return type(result).model_validate(verdict.transformed_message["result"])
        return result

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None, **kwargs: Any) -> Any:
        request = {
            "jsonrpc": "2.0",
            "id": f"ct-{uuid.uuid4().hex[:8]}",
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}},
        }
        verdict = await self._firewall.decide(
            request, direction=Direction.REQUEST, server=self._server,
            session_id=self._session_id, tool=name,
        )
        if not verdict.allowed:
            return self._denied(name, verdict)
        if verdict.transformed_message is not None:
            arguments = verdict.transformed_message["params"].get("arguments", arguments)

        result = await self._session.call_tool(name, arguments, **kwargs)

        response = {
            "jsonrpc": "2.0",
            "id": request["id"],
            "result": result.model_dump(mode="json", by_alias=True, exclude_none=True),
        }
        verdict = await self._firewall.decide(
            response, direction=Direction.RESPONSE, server=self._server,
            session_id=self._session_id, method="tools/call", tool=name,
        )
        if not verdict.allowed:
            return self._denied(name, verdict)
        if verdict.transformed_message is not None:
            return type(result).model_validate(verdict.transformed_message["result"])
        return result

    # ------------------------------------------------------------------
    def _denied(self, tool: str, verdict: Any) -> Any:
        if self._on_deny == "raise":
            raise ToolBlockedError(verdict, tool)
        from mcp.types import CallToolResult, TextContent  # lazy: sdk optional

        return CallToolResult(
            content=[TextContent(type="text",
                                 text=f"Blocked by MCP Callguard: {verdict.reason or 'policy'}")],
            isError=True,
        )


def guard_client_session(
    session: Any,
    firewall: Firewall,
    *,
    server: str = "default",
    session_id: str | None = None,
    on_deny: str = "result",
) -> GuardedClientSession:
    return GuardedClientSession(
        session, firewall, server=server, session_id=session_id, on_deny=on_deny
    )

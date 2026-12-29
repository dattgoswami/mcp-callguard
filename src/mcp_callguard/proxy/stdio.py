"""Stdio proxy: wrap any stdio MCP server with the firewall.

The MCP client launches *us* instead of the real server:

    { "command": "mcp-callguard",
      "args": ["wrap", "--policy", "policy.yaml", "--server", "github",
               "--", "npx", "-y", "@modelcontextprotocol/server-github"] }

We spawn the real server as a child process and sit on both pipes:

    client stdin ──▶ [firewall: request path] ──▶ child stdin
    client stdout ◀── [firewall: response path] ◀── child stdout
    child stderr ──▶ our stderr (untouched)

Wire format: newline-delimited JSON-RPC (the MCP stdio transport). Non-JSON
lines pass through untouched so we never corrupt a server that logs to
stdout by accident.

Each message is handled in its own task so a slow human approval can't
starve protocol pings; concurrent writes are serialized per pipe. JSON-RPC
matches responses by id, so reordering under concurrency is safe.

Deny semantics:
  * blocked request      -> the *sender* gets an error/blocked-tool reply and
                            the other side never sees the message
  * blocked response     -> the *recipient* gets a substituted error instead
  * blocked notification -> dropped
This holds in both directions, so server-initiated requests (sampling/
elicitation) are gated correctly too.
"""

from __future__ import annotations

import asyncio
import sys
from dataclasses import dataclass
from typing import Any

from .. import jsonrpc
from ..firewall import Firewall
from ..types import Direction

_LIMIT = 32 * 1024 * 1024  # max line length; MCP payloads can be large


@dataclass
class _Pending:
    method: str | None
    tool: str | None


class _Side:
    """One writable pipe end plus its write lock."""

    def __init__(self, writer: asyncio.StreamWriter) -> None:
        self.writer = writer
        self.lock = asyncio.Lock()

    async def send(self, message: dict[str, Any]) -> None:
        async with self.lock:
            self.writer.write(jsonrpc.dump_line(message))
            await self.writer.drain()

    async def send_raw(self, line: bytes) -> None:
        async with self.lock:
            self.writer.write(line)
            await self.writer.drain()


class StdioProxy:
    def __init__(
        self,
        firewall: Firewall,
        command: list[str],
        *,
        server_name: str = "default",
        session_id: str = "stdio",
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        on_deny: str = "tool_error",  # tool_error | error
    ) -> None:
        if not command:
            raise ValueError("wrapped server command must not be empty")
        self.firewall = firewall
        self.command = command
        self.server_name = server_name
        self.session_id = session_id
        self.env = env
        self.cwd = cwd
        self.on_deny = on_deny
        #: id -> method/tool for requests the CLIENT sent (awaiting server response)
        self._client_pending: dict[Any, _Pending] = {}
        #: id -> method for requests the SERVER sent (sampling/elicitation)
        self._server_pending: dict[Any, _Pending] = {}
        self._tasks: set[asyncio.Task[None]] = set()
        self._to_client: _Side | None = None
        self._to_child: _Side | None = None

    # ------------------------------------------------------------------
    async def run(self) -> int:
        proc = await asyncio.create_subprocess_exec(
            *self.command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=None,  # child stderr inherits ours: logs stay visible
            env=self.env,
            cwd=self.cwd,
            limit=_LIMIT,
        )
        assert proc.stdin and proc.stdout

        loop = asyncio.get_running_loop()
        client_reader = asyncio.StreamReader(limit=_LIMIT)
        await loop.connect_read_pipe(
            lambda: asyncio.StreamReaderProtocol(client_reader, loop=loop), sys.stdin
        )
        transport, protocol = await loop.connect_write_pipe(
            lambda: asyncio.streams.FlowControlMixin(loop=loop), sys.stdout
        )
        client_writer = asyncio.StreamWriter(transport, protocol, None, loop)

        self._to_client = _Side(client_writer)
        self._to_child = _Side(proc.stdin)

        try:
            await asyncio.gather(
                self._pump(client_reader, direction=Direction.REQUEST),
                self._pump(proc.stdout, direction=Direction.RESPONSE),
            )
        finally:
            if self._tasks:
                await asyncio.gather(*self._tasks, return_exceptions=True)
            if proc.stdin and not proc.stdin.is_closing():
                proc.stdin.close()
        return await proc.wait()

    # ------------------------------------------------------------------
    def _destination(self, direction: Direction) -> _Side:
        side = self._to_child if direction is Direction.REQUEST else self._to_client
        assert side is not None
        return side

    def _source(self, direction: Direction) -> _Side:
        side = self._to_client if direction is Direction.REQUEST else self._to_child
        assert side is not None
        return side

    async def _pump(self, reader: asyncio.StreamReader, *, direction: Direction) -> None:
        while True:
            try:
                line = await reader.readline()
            except (asyncio.LimitOverrunError, ValueError):
                # line too long to even parse: cannot inspect -> fail closed
                print("mcp-callguard: dropping oversized message line", file=sys.stderr)
                continue
            if not line:
                break
            message = jsonrpc.parse_line(line)
            if message is None:
                await self._destination(direction).send_raw(line)  # non-protocol output
                continue
            task = asyncio.create_task(self._handle(message, direction))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    # ------------------------------------------------------------------
    def _classify(self, message: dict[str, Any], direction: Direction) -> tuple[str | None, str | None]:
        """Resolve (method, tool), maintaining pending-request state."""
        msg_id = message.get("id")
        if jsonrpc.is_response(message):
            pending_map = self._client_pending if direction is Direction.RESPONSE else self._server_pending
            pending = pending_map.pop(msg_id, None)
            return (pending.method, pending.tool) if pending else (None, None)
        method = jsonrpc.method_of(message)
        tool = jsonrpc.tool_name_of(message)
        if jsonrpc.is_request(message):
            pending_map = self._client_pending if direction is Direction.REQUEST else self._server_pending
            pending_map[msg_id] = _Pending(method=method, tool=tool)
        return method, tool

    async def _handle(self, message: dict[str, Any], direction: Direction) -> None:
        method, tool = self._classify(message, direction)
        try:
            verdict = await self.firewall.decide(
                message,
                direction=direction,
                server=self.server_name,
                session_id=self.session_id,
                method=method,
                tool=tool,
            )
            allowed, reason = verdict.allowed, verdict.reason
            outbound = verdict.transformed_message or message
        except Exception as exc:
            # the firewall itself failing must not silently pass traffic
            print(f"mcp-callguard: internal error, blocking message: {exc!r}", file=sys.stderr)
            allowed, reason, outbound = False, f"firewall internal error: {exc}", message

        if allowed:
            await self._destination(direction).send(outbound)
            return
        await self._deny(message, direction, reason or "blocked by policy", method)

    # ------------------------------------------------------------------
    async def _deny(
        self,
        message: dict[str, Any],
        direction: Direction,
        reason: str,
        method: str | None,
    ) -> None:
        msg_id = message.get("id")
        if jsonrpc.is_notification(message):
            return

        if method == jsonrpc.METHOD_TOOLS_CALL and self.on_deny == "tool_error":
            reply = jsonrpc.blocked_tool_response(msg_id, reason)
        else:
            reply = jsonrpc.error_response(msg_id, f"Blocked by MCP Callguard: {reason}")

        if jsonrpc.is_request(message):
            # sender gets the refusal; recipient never sees the request
            if direction is Direction.REQUEST:
                self._client_pending.pop(msg_id, None)
            else:
                self._server_pending.pop(msg_id, None)
            await self._source(direction).send(reply)
        else:
            # blocked response: recipient gets a substitute answer
            await self._destination(direction).send(reply)


async def run_stdio_proxy(
    firewall: Firewall,
    command: list[str],
    **kwargs: Any,
) -> int:
    return await StdioProxy(firewall, command, **kwargs).run()

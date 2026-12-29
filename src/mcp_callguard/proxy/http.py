"""HTTP mode: MCP reverse proxy + decision API (ASGI, Starlette).

Designed to slot into a gateway chain — in particular ferrum-gateway
(pingora): run this app as ferrum's MCP upstream, or in front of ferrum,
or standalone. Conventions intentionally match ferrum-gateway:

  * one JSON-RPC message per POST body (batches rejected with -32600)
  * policy failures return HTTP 200 with a JSON-RPC ``error`` object
    (codes -32001/-32002/... shared with ferrum) so intermediaries never
    retry a denial
  * session identity from ``Mcp-Session-Id`` or ``x-ferrum-session-id``
  * rejections set ``x-mcp-callguard-rejection`` (ferrum sets
    ``x-ferrum-mcp-rejection``)

Endpoints:
  POST   /mcp/{server}   proxy a JSON-RPC message to the routed upstream;
                         handles JSON and SSE (text/event-stream) responses,
                         inspecting every event in the stream
  GET    /mcp/{server}   attach to the upstream's SSE stream (server push)
  DELETE /mcp/{server}   pass through (streamable-HTTP session teardown)
  POST   /v1/decide      ext-authz-style decision API: send a message +
                         context, get a verdict (for gateways that want to
                         enforce elsewhere)
  POST   /v1/events      audit-sink for ferrum's tokengate-shaped usage
                         events (observe-only integration)
  GET    /healthz, /readyz

Requires the ``http`` extra: pip install -e '.[http]' from a source checkout.
"""

from __future__ import annotations

import json
from typing import Any, AsyncIterator

try:
    import httpx
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse, Response, StreamingResponse
    from starlette.routing import Route
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "HTTP mode needs the 'http' extra: pip install -e '.[http]' from a source checkout"
    ) from exc

from .. import jsonrpc
from ..firewall import Firewall
from ..types import Direction

_HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length",
}

SESSION_HEADERS = ("mcp-session-id", "x-ferrum-session-id", "x-session-id")
REJECTION_HEADER = "x-mcp-callguard-rejection"


def _session_id(request: Request) -> str:
    for header in SESSION_HEADERS:
        value = request.headers.get(header)
        if value:
            return value[:128]
    client = request.client
    return f"ip:{client.host}" if client else "unknown"


def _forward_headers(request: Request) -> dict[str, str]:
    return {
        k: v for k, v in request.headers.items()
        if k.lower() not in _HOP_HEADERS
    }


class _SSEEventParser:
    """Incremental server-sent-events parser (data/event/id fields)."""

    def __init__(self) -> None:
        self._buffer = ""

    def feed(self, chunk: str) -> list[dict[str, str]]:
        self._buffer += chunk
        events: list[dict[str, str]] = []
        while "\n\n" in self._buffer:
            raw, self._buffer = self._buffer.split("\n\n", 1)
            fields: dict[str, str] = {}
            data_lines: list[str] = []
            for line in raw.split("\n"):
                line = line.rstrip("\r")
                if not line or line.startswith(":"):
                    continue
                key, _, value = line.partition(":")
                value = value.removeprefix(" ")
                if key == "data":
                    data_lines.append(value)
                else:
                    fields[key] = value
            fields["data"] = "\n".join(data_lines)
            events.append(fields)
        return events


def _format_sse(fields: dict[str, str]) -> bytes:
    lines = []
    for key in ("event", "id", "retry"):
        if key in fields and fields[key]:
            lines.append(f"{key}: {fields[key]}")
    for data_line in fields.get("data", "").split("\n"):
        lines.append(f"data: {data_line}")
    return ("\n".join(lines) + "\n\n").encode("utf-8")


class MCPProxyApp:
    def __init__(
        self,
        firewall: Firewall,
        routes: dict[str, str],
        *,
        timeout_seconds: float = 60.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        """routes: logical server name -> upstream MCP endpoint URL."""
        if not routes:
            raise ValueError("at least one route (server=upstream_url) is required")
        self.firewall = firewall
        self.routes = routes
        self.client = httpx.AsyncClient(
            timeout=httpx.Timeout(timeout_seconds, read=None), transport=transport
        )
        #: (session_id, request_id) -> (method, tool), for response attribution
        self._pending: dict[tuple[str, Any], tuple[str | None, str | None]] = {}

    # ------------------------------------------------------------------
    def _upstream(self, server: str) -> str | None:
        if server in self.routes:
            return self.routes[server]
        if server == "default" and len(self.routes) == 1:
            return next(iter(self.routes.values()))
        return None

    def _denied_body(self, message: dict[str, Any], reason: str, method: str | None) -> dict[str, Any]:
        msg_id = message.get("id")
        if method == jsonrpc.METHOD_TOOLS_CALL:
            return jsonrpc.blocked_tool_response(msg_id, reason)
        code = (
            jsonrpc.CODE_APPROVAL_REQUIRED
            if reason and reason.startswith("approval")
            else jsonrpc.CODE_POLICY_DENIED
        )
        return jsonrpc.error_response(msg_id, f"Blocked by MCP Callguard: {reason}", code=code)

    async def _inspect_response_message(
        self, raw: dict[str, Any], server: str, session_id: str
    ) -> dict[str, Any]:
        """Run one server->client message through the firewall; return what to emit."""
        method = tool = None
        if jsonrpc.is_response(raw):
            method, tool = self._pending.pop((session_id, raw.get("id")), (None, None))
        else:
            method = jsonrpc.method_of(raw)
        verdict = await self.firewall.decide(
            raw, direction=Direction.RESPONSE, server=server,
            session_id=session_id, method=method, tool=tool,
        )
        if verdict.allowed:
            return verdict.transformed_message or raw
        return self._denied_body(raw, verdict.reason or "blocked by policy", method)

    # ------------------------------------------------------------------
    async def handle_post(self, request: Request) -> Response:
        server = request.path_params.get("server", "default")
        upstream = self._upstream(server)
        if upstream is None:
            return JSONResponse({"error": f"unknown MCP route {server!r}"}, status_code=404)
        session_id = _session_id(request)

        try:
            message = json.loads(await request.body())
        except json.JSONDecodeError:
            return JSONResponse(
                jsonrpc.error_response(None, "invalid JSON", code=jsonrpc.CODE_INVALID_REQUEST)
            )
        if isinstance(message, list):
            return JSONResponse(
                jsonrpc.error_response(None, "batch requests are not supported",
                                       code=jsonrpc.CODE_INVALID_REQUEST)
            )
        if not isinstance(message, dict):
            return JSONResponse(
                jsonrpc.error_response(None, "expected a JSON-RPC object",
                                       code=jsonrpc.CODE_INVALID_REQUEST)
            )

        method = jsonrpc.method_of(message)
        tool = jsonrpc.tool_name_of(message)

        verdict = await self.firewall.decide(
            message, direction=Direction.REQUEST, server=server,
            session_id=session_id, method=method, tool=tool,
        )
        if not verdict.allowed:
            reason = verdict.reason or "blocked by policy"
            body = self._denied_body(message, reason, method)
            # HTTP 200 + JSON-RPC error: same convention as ferrum-gateway
            return JSONResponse(body, headers={REJECTION_HEADER: reason[:200]})

        outbound = verdict.transformed_message or message
        if jsonrpc.is_request(outbound):
            self._pending[(session_id, outbound.get("id"))] = (method, tool)

        upstream_response = await self.client.request(
            "POST", upstream,
            content=json.dumps(outbound).encode("utf-8"),
            headers={**_forward_headers(request), "content-type": "application/json"},
        )

        content_type = upstream_response.headers.get("content-type", "")
        response_headers = {
            k: v for k, v in upstream_response.headers.items()
            if k.lower() not in _HOP_HEADERS and k.lower() != "content-type"
        }

        if content_type.startswith("text/event-stream"):
            # upstream answered on a stream (streamable HTTP): inspect per event
            return StreamingResponse(
                self._inspect_sse(upstream_response, server, session_id),
                media_type="text/event-stream",
                headers=response_headers,
                status_code=upstream_response.status_code,
            )

        body = upstream_response.content
        reply = jsonrpc.parse_line(body) if body.strip() else None
        if reply is None:
            return Response(
                content=body, status_code=upstream_response.status_code,
                headers=response_headers, media_type=content_type or None,
            )
        emitted = await self._inspect_response_message(reply, server, session_id)
        return JSONResponse(emitted, status_code=upstream_response.status_code,
                            headers=response_headers)

    # ------------------------------------------------------------------
    async def _inspect_sse(
        self, upstream_response: httpx.Response, server: str, session_id: str
    ) -> AsyncIterator[bytes]:
        parser = _SSEEventParser()
        try:
            async for chunk in upstream_response.aiter_text():
                for event in parser.feed(chunk):
                    data = event.get("data", "")
                    parsed = jsonrpc.parse_line(data) if data else None
                    if parsed is None:
                        yield _format_sse(event)
                        continue
                    emitted = await self._inspect_response_message(parsed, server, session_id)
                    event["data"] = json.dumps(emitted, ensure_ascii=False)
                    yield _format_sse(event)
        finally:
            await upstream_response.aclose()

    async def handle_get(self, request: Request) -> Response:
        """Attach to the upstream SSE stream (server-push channel)."""
        server = request.path_params.get("server", "default")
        upstream = self._upstream(server)
        if upstream is None:
            return JSONResponse({"error": f"unknown MCP route {server!r}"}, status_code=404)
        session_id = _session_id(request)

        upstream_request = self.client.build_request(
            "GET", upstream, headers={**_forward_headers(request), "accept": "text/event-stream"}
        )
        upstream_response = await self.client.send(upstream_request, stream=True)
        if not upstream_response.headers.get("content-type", "").startswith("text/event-stream"):
            content = await upstream_response.aread()
            await upstream_response.aclose()
            return Response(content=content, status_code=upstream_response.status_code)
        return StreamingResponse(
            self._inspect_sse(upstream_response, server, session_id),
            media_type="text/event-stream",
            status_code=upstream_response.status_code,
        )

    async def handle_delete(self, request: Request) -> Response:
        server = request.path_params.get("server", "default")
        upstream = self._upstream(server)
        if upstream is None:
            return JSONResponse({"error": f"unknown MCP route {server!r}"}, status_code=404)
        upstream_response = await self.client.request(
            "DELETE", upstream, headers=_forward_headers(request)
        )
        return Response(content=upstream_response.content,
                        status_code=upstream_response.status_code)

    # ------------------------------------------------------------------
    async def handle_decide(self, request: Request) -> Response:
        """Ext-authz-style decision endpoint.

        Body: {"message": {...}, "direction": "request"|"response",
               "server": "...", "session_id": "...",
               "method": optional, "tool": optional,
               "resolve_approvals": false}
        """
        try:
            payload = json.loads(await request.body())
            message = payload["message"]
            direction = payload.get("direction", "request")
        except (json.JSONDecodeError, KeyError, TypeError):
            return JSONResponse({"error": "expected {message, direction, ...}"}, status_code=400)

        kwargs: dict[str, Any] = dict(
            direction=direction,
            server=str(payload.get("server", "default")),
            session_id=str(payload.get("session_id", _session_id(request))),
            method=payload.get("method"),
            tool=payload.get("tool"),
        )
        if payload.get("resolve_approvals", False):
            verdict = await self.firewall.decide(message, **kwargs)
        else:
            verdict = self.firewall.check(message, **kwargs)
        return JSONResponse(
            {
                **verdict.to_dict(),
                "allowed": verdict.allowed,
                "transformed_message": verdict.transformed_message,
            }
        )

    async def handle_events(self, request: Request) -> Response:
        """Ingest ferrum-gateway/tokengate-shaped usage events into the audit log."""
        try:
            payload = json.loads(await request.body())
        except json.JSONDecodeError:
            return JSONResponse({"error": "invalid JSON"}, status_code=400)
        events = payload.get("events", payload) if isinstance(payload, dict) else payload
        if not isinstance(events, list):
            events = [events]
        for event in events:
            self.firewall.audit.write({"type": "gateway_event", "event": event})
        return JSONResponse({"accepted": len(events)})

    async def handle_health(self, request: Request) -> Response:
        return JSONResponse({"status": "ok", "routes": sorted(self.routes)})

    # ------------------------------------------------------------------
    def build(self) -> Starlette:
        import contextlib

        @contextlib.asynccontextmanager
        async def lifespan(app: Starlette):
            try:
                yield
            finally:
                await self.client.aclose()

        return Starlette(
            lifespan=lifespan,
            routes=[
                Route("/mcp", self.handle_post, methods=["POST"]),
                Route("/mcp", self.handle_get, methods=["GET"]),
                Route("/mcp", self.handle_delete, methods=["DELETE"]),
                Route("/mcp/{server}", self.handle_post, methods=["POST"]),
                Route("/mcp/{server}", self.handle_get, methods=["GET"]),
                Route("/mcp/{server}", self.handle_delete, methods=["DELETE"]),
                Route("/v1/decide", self.handle_decide, methods=["POST"]),
                Route("/v1/events", self.handle_events, methods=["POST"]),
                Route("/healthz", self.handle_health, methods=["GET"]),
                Route("/readyz", self.handle_health, methods=["GET"]),
            ],
        )


def create_app(
    firewall: Firewall,
    routes: dict[str, str],
    *,
    timeout_seconds: float = 60.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> Starlette:
    return MCPProxyApp(
        firewall, routes, timeout_seconds=timeout_seconds, transport=transport
    ).build()

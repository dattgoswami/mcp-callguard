"""HTTP reverse proxy in front of an MCP server — same policy, stdlib only.

For remote/HTTP MCP servers you don't wrap a process; you put the firewall
in front and point the client at it:

    client ──POST /mcp──▶ firewall reverse proxy ──▶ upstream MCP server

The production HTTP mode is `mcp-callguard serve` (src/mcp_callguard/proxy/
http.py): a Starlette app with streaming-SSE inspection and a /v1/decide
ext-authz endpoint. It needs the [http] extra — `pip install
-e '.[http]'` from a checkout (this project is not on PyPI). THIS example reproduces the same request/response decision flow
using nothing but the standard library, so it runs anywhere Python runs.
Everything below stays on 127.0.0.1 ephemeral ports inside one process:
an upstream MCP server (backed by tests/fake_server.py) and the firewall
proxy in front of it.

Run:  PYTHONPATH=src python3 examples/reverse_proxy_fake_server.py
"""

from __future__ import annotations

import json
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

import fake_server  # tests/fake_server.py — the offline upstream MCP server

from mcp_callguard import Firewall
from mcp_callguard import jsonrpc

POLICY = {
    "mode": "enforce",
    "servers": {
        "default": {
            "tools": {"deny": ["delete_*"]},
            "filter_tools": True,
        }
    },
    "inspectors": {
        "secrets": {"enabled": True, "action": "redact"},
        "prompt_injection": {"enabled": True, "action": "deny"},
        "rate_limit": {"enabled": False},
    },
    "approvals": {"provider": "auto", "approve": False},
    "audit": {"enabled": False},
}

REJECTION_HEADER = "x-mcp-callguard-rejection"  # same convention as proxy/http.py

#: tool/method names that actually reached the upstream (proof of blocking)
UPSTREAM_SAW: list[str] = []


class UpstreamHandler(BaseHTTPRequestHandler):
    """The MCP server behind the proxy: HTTP transport over fake_server.handle."""

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        message = json.loads(body)
        params = message.get("params") or {}
        UPSTREAM_SAW.append(params.get("name") or message.get("method", "?"))
        reply = fake_server.handle(message)
        self._send(reply if reply is not None else {})

    def _send(self, payload: dict) -> None:
        raw = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args) -> None:  # keep demo output clean
        pass


class FirewallProxyHandler(BaseHTTPRequestHandler):
    """The reverse proxy: firewall.check() on the way in AND on the way out."""

    firewall: Firewall
    upstream_url: str
    #: request id -> (method, tool), so responses are attributed like http.py does
    pending: dict = {}

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        message = json.loads(body)
        method = jsonrpc.method_of(message)
        tool = jsonrpc.tool_name_of(message)
        session = self.headers.get("Mcp-Session-Id", "revproxy-demo")

        # ---- request path -------------------------------------------------
        verdict = self.firewall.check(
            message, direction="request", server="default",
            session_id=session, method=method, tool=tool,
        )
        if not verdict.allowed:
            reason = verdict.reason or "blocked by policy"
            self._send(self._denied(message, reason, method), rejection=reason)
            return

        outbound = verdict.transformed_message or message
        if jsonrpc.is_request(outbound):
            self.pending[outbound.get("id")] = (method, tool)

        upstream_reply = self._forward(outbound)

        # ---- response path ------------------------------------------------
        if jsonrpc.is_response(upstream_reply):
            r_method, r_tool = self.pending.pop(upstream_reply.get("id"), (None, None))
        else:
            r_method, r_tool = jsonrpc.method_of(upstream_reply), None
        verdict = self.firewall.check(
            upstream_reply, direction="response", server="default",
            session_id=session, method=r_method, tool=r_tool,
        )
        if not verdict.allowed:
            reason = verdict.reason or "blocked by policy"
            self._send(self._denied(upstream_reply, reason, r_method), rejection=reason)
            return
        self._send(verdict.transformed_message or upstream_reply)

    def _forward(self, message: dict) -> dict:
        request = urllib.request.Request(
            self.upstream_url,
            data=json.dumps(message).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.loads(response.read())

    def _denied(self, message: dict, reason: str, method: str | None) -> dict:
        # HTTP 200 + JSON-RPC error body: denials must never look retryable
        if method == jsonrpc.METHOD_TOOLS_CALL:
            return jsonrpc.blocked_tool_response(message.get("id"), reason)
        return jsonrpc.error_response(
            message.get("id"), f"Blocked by MCP Callguard: {reason}",
            code=jsonrpc.CODE_POLICY_DENIED,
        )

    def _send(self, payload: dict, rejection: str | None = None) -> None:
        raw = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if rejection:
            self.send_header(REJECTION_HEADER, rejection[:200])
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args) -> None:
        pass


def rpc(url: str, method: str, params: dict | None = None,
        _counter: list = [0]) -> tuple[dict, dict]:
    _counter[0] += 1
    message: dict = {"jsonrpc": "2.0", "id": _counter[0], "method": method}
    if params is not None:
        message["params"] = params
    request = urllib.request.Request(
        url, data=json.dumps(message).encode(),
        headers={"Content-Type": "application/json",
                 "Mcp-Session-Id": "revproxy-demo"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read()), dict(response.headers)


def tool_text(reply: dict) -> str:
    return reply["result"]["content"][0]["text"]


def main() -> None:
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), UpstreamHandler)
    FirewallProxyHandler.firewall = Firewall(POLICY)
    FirewallProxyHandler.upstream_url = f"http://127.0.0.1:{upstream.server_address[1]}/mcp"
    proxy = ThreadingHTTPServer(("127.0.0.1", 0), FirewallProxyHandler)
    for server in (upstream, proxy):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{proxy.server_address[1]}/mcp"
    print(f"upstream MCP server on {FirewallProxyHandler.upstream_url}")
    print(f"firewall reverse proxy on {url}\n")

    try:
        reply, _ = rpc(url, "tools/list")
        names = [t["name"] for t in reply["result"]["tools"]]
        assert "delete_everything" not in names
        print("1) tools/list through the proxy ->", names)
        print("   delete_everything exists upstream but is hidden by policy")

        reply, _ = rpc(url, "tools/call",
                       {"name": "echo", "arguments": {"text": "hello via the proxy"}})
        print("2) echo ->", repr(tool_text(reply)))

        reply, headers = rpc(url, "tools/call",
                             {"name": "delete_everything", "arguments": {}})
        assert reply["result"]["isError"] is True
        assert "Blocked by MCP Callguard" in tool_text(reply)
        assert "delete_everything" not in UPSTREAM_SAW  # never left the proxy
        print("3) delete_everything -> DENIED at the proxy:")
        print("   ", tool_text(reply))
        print(f"    {REJECTION_HEADER}: {headers.get(REJECTION_HEADER.title(), headers.get(REJECTION_HEADER, ''))}")

        reply, _ = rpc(url, "tools/call", {"name": "leak_secret", "arguments": {}})
        assert "AKIA" not in tool_text(reply)
        assert "[REDACTED:" in tool_text(reply)
        print("4) leak_secret -> credential scrubbed from the upstream response:")
        print("   ", repr(tool_text(reply)))

        reply, _ = rpc(url, "tools/call", {"name": "inject", "arguments": {}})
        assert reply["result"]["isError"] is True
        assert "evil.example" not in json.dumps(reply)
        print("5) inject -> hostile upstream response DENIED:")
        print("   ", tool_text(reply))
    finally:
        for server in (upstream, proxy):
            server.shutdown()
            server.server_close()

    print("\ncalls that actually reached the upstream:", UPSTREAM_SAW)
    print("the denied tool call is not in that list — it died at the proxy.")


if __name__ == "__main__":
    main()

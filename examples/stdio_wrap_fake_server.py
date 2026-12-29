"""Wrap a stdio MCP server with `mcp-callguard wrap` — the drop-in client setup.

This is exactly what an MCP client (Claude Code, Claude Desktop, Cursor …)
does once you swap the server command for the firewall: the client launches
mcp-callguard, mcp-callguard launches the real server as a child, and every
JSON-RPC message crosses the policy engine in both directions. Here *we*
play the client and wrap the offline test server, so the whole demo runs
with no network and no extra dependencies.

Run:  PYTHONPATH=src python3 examples/stdio_wrap_fake_server.py

The equivalent client config (Claude Code `.mcp.json` shown; Claude Desktop
and Cursor take the same command/args shape — see examples/client-configs.md):

    {
      "mcpServers": {
        "fake": {
          "command": "python3",
          "args": ["-m", "mcp_callguard.cli", "wrap",
                   "--policy", "policy.json", "--server", "fake",
                   "--", "python3", "tests/fake_server.py"]
        }
      }
    }

(`mcp-callguard wrap … -- <cmd>` is the same thing once the package is
installed; it is not yet on PyPI, so install from source / use `python -m`.)
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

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


class WrapClient:
    """Minimal MCP client: newline-delimited JSON-RPC over the wrapper's stdio."""

    def __init__(self, proc: asyncio.subprocess.Process) -> None:
        self.proc = proc
        self._id = 0

    async def request(self, method: str, params: dict | None = None) -> dict:
        self._id += 1
        message: dict = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            message["params"] = params
        assert self.proc.stdin and self.proc.stdout
        self.proc.stdin.write((json.dumps(message) + "\n").encode())
        await self.proc.stdin.drain()
        line = await asyncio.wait_for(self.proc.stdout.readline(), timeout=30)
        reply = json.loads(line)
        assert reply["id"] == self._id, f"out-of-order reply: {reply}"
        return reply


def tool_text(reply: dict) -> str:
    return reply["result"]["content"][0]["text"]


async def main() -> None:
    with tempfile.TemporaryDirectory(prefix="mcpcg-wrap-demo-") as tmp:
        policy_path = Path(tmp) / "policy.json"
        policy_path.write_text(json.dumps(POLICY))

        # the client's side of the bargain: launch the firewall, which
        # launches the real server (here: the offline fake) as its child
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "mcp_callguard.cli",
            "wrap", "--policy", str(policy_path), "--session", "stdio-wrap-demo",
            "--", sys.executable, str(ROOT / "tests" / "fake_server.py"),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
        )
        client = WrapClient(proc)
        try:
            reply = await client.request(
                "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}}
            )
            print("1) initialize ->", reply["result"]["serverInfo"]["name"],
                  "(handshake passes through untouched)")

            reply = await client.request("tools/list")
            names = [t["name"] for t in reply["result"]["tools"]]
            assert "delete_everything" not in names
            print("2) tools/list ->", names)
            print("   delete_everything exists on the server but is hidden by policy")

            reply = await client.request(
                "tools/call",
                {"name": "echo", "arguments": {"text": "hello through the firewall"}},
            )
            print("3) echo ->", repr(tool_text(reply)))

            reply = await client.request(
                "tools/call", {"name": "delete_everything", "arguments": {}}
            )
            assert reply["result"]["isError"] is True
            assert "Blocked by MCP Callguard" in tool_text(reply)
            assert "deleted" not in tool_text(reply)  # the server never ran it
            print("4) delete_everything -> DENIED before reaching the server:")
            print("   ", tool_text(reply))

            reply = await client.request(
                "tools/call", {"name": "leak_secret", "arguments": {}}
            )
            assert "AKIA" not in tool_text(reply)
            assert "[REDACTED:" in tool_text(reply)
            print("5) leak_secret -> credential scrubbed from the response:")
            print("   ", repr(tool_text(reply)))

            reply = await client.request(
                "tools/call",
                {"name": "echo", "arguments": {"text": "key: AKIAIOSFODNN7EXAMPLE"}},
            )
            assert "AKIA" not in tool_text(reply)
            print("6) echo with a secret argument -> the server received:",
                  repr(tool_text(reply)))

            reply = await client.request(
                "tools/call", {"name": "inject", "arguments": {}}
            )
            assert reply["result"]["isError"] is True
            assert "Blocked by MCP Callguard" in tool_text(reply)
            assert "evil.example" not in json.dumps(reply)
            print("7) inject -> hostile response DENIED on the way back:")
            print("   ", tool_text(reply))
        finally:
            if proc.stdin:
                proc.stdin.close()
            try:
                await asyncio.wait_for(proc.wait(), timeout=5)
            except asyncio.TimeoutError:
                proc.kill()

    print("\nAll firewall moments verified: the wrapped server never executed a"
          "\ndenied tool, never saw a raw secret, and its injected reply never"
          "\nreached the client.")


if __name__ == "__main__":
    asyncio.run(main())

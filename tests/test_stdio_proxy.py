"""End-to-end: real `mcp-callguard wrap` subprocess wrapping the fake MCP server.

client (this test) <-> mcp-callguard wrap <-> tests/fake_server.py
"""

import asyncio
import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).parent
FAKE_SERVER = HERE / "fake_server.py"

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


class ProxyClient:
    def __init__(self, proc: asyncio.subprocess.Process) -> None:
        self.proc = proc
        self._id = 0

    async def request(self, method: str, params: dict | None = None) -> dict:
        self._id += 1
        message: dict = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            message["params"] = params
        assert self.proc.stdin
        self.proc.stdin.write((json.dumps(message) + "\n").encode())
        await self.proc.stdin.drain()
        assert self.proc.stdout
        line = await asyncio.wait_for(self.proc.stdout.readline(), timeout=15)
        reply = json.loads(line)
        assert reply["id"] == self._id
        return reply


@pytest.fixture
async def proxy(tmp_path):
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(POLICY))
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "mcp_callguard.cli",
        "wrap", "--policy", str(policy_path), "--session", "e2e",
        "--", sys.executable, str(FAKE_SERVER),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    client = ProxyClient(proc)
    yield client
    if proc.stdin:
        proc.stdin.close()
    try:
        await asyncio.wait_for(proc.wait(), timeout=5)
    except asyncio.TimeoutError:
        proc.kill()


async def test_initialize_passes_through(proxy):
    reply = await proxy.request("initialize", {"protocolVersion": "2025-06-18",
                                               "capabilities": {}})
    assert reply["result"]["serverInfo"]["name"] == "fake-server"


async def test_tools_list_filters_denied_tools(proxy):
    reply = await proxy.request("tools/list")
    names = [t["name"] for t in reply["result"]["tools"]]
    assert "echo" in names
    assert "delete_everything" not in names  # hidden by filter_tools


async def test_allowed_tool_call_roundtrips(proxy):
    reply = await proxy.request("tools/call",
                                {"name": "echo", "arguments": {"text": "hello"}})
    assert reply["result"]["content"][0]["text"] == "hello"
    assert "isError" not in reply["result"]


async def test_denied_tool_call_blocked_before_server(proxy):
    reply = await proxy.request("tools/call",
                                {"name": "delete_everything", "arguments": {}})
    assert reply["result"]["isError"] is True
    text = reply["result"]["content"][0]["text"]
    assert "Blocked by MCP Callguard" in text
    # and the server definitely didn't execute: its reply would say "deleted"
    assert "deleted" not in text


async def test_secret_in_response_redacted(proxy):
    reply = await proxy.request("tools/call", {"name": "leak_secret", "arguments": {}})
    text = reply["result"]["content"][0]["text"]
    assert "AKIA" not in text
    assert "[REDACTED:aws_access_key_id]" in text


async def test_injected_response_blocked(proxy):
    reply = await proxy.request("tools/call", {"name": "inject", "arguments": {}})
    assert reply["result"]["isError"] is True
    assert "Blocked by MCP Callguard" in reply["result"]["content"][0]["text"]
    assert "evil.example" not in json.dumps(reply)


async def test_secret_in_request_arguments_redacted_not_leaked(proxy):
    reply = await proxy.request(
        "tools/call",
        {"name": "echo", "arguments": {"text": "key: AKIAIOSFODNN7EXAMPLE"}},
    )
    # echo returns what the SERVER received — proving the secret was
    # scrubbed before leaving the client side
    assert "AKIA" not in reply["result"]["content"][0]["text"]

"""The generic guard_tool decorator (framework-agnostic embedding)."""

import pytest

from mcp_callguard import Firewall
from mcp_callguard.integrations import ToolBlockedError, guard_tool

POLICY = {
    "servers": {"default": {"tools": {"deny": ["dangerous_*"], "approve": ["gated_*"]}}},
    "inspectors": {"secrets": {"enabled": True, "action": "redact"}},
    "approvals": {"provider": "auto", "approve": True},
    "audit": {"enabled": False},
}


def test_allowed_tool_runs():
    fw = Firewall(POLICY)

    @guard_tool(fw)
    def add(a: int, b: int) -> int:
        return a + b

    assert add(a=2, b=3) == 5


def test_denied_tool_raises():
    fw = Firewall(POLICY)

    @guard_tool(fw, name="dangerous_wipe")
    def wipe() -> str:
        raise AssertionError("must never run")

    with pytest.raises(ToolBlockedError):
        wipe()


def test_denied_tool_as_result():
    fw = Firewall(POLICY)

    @guard_tool(fw, name="dangerous_wipe", on_deny="result")
    def wipe() -> str:
        raise AssertionError("must never run")

    assert "Blocked by MCP Callguard" in wipe()


def test_result_redaction():
    fw = Firewall(POLICY)

    @guard_tool(fw)
    def read_config() -> str:
        return "aws key AKIAIOSFODNN7EXAMPLE here"

    out = read_config()
    assert "AKIA" not in out and "[REDACTED" in out


def test_sync_approval_fails_closed():
    fw = Firewall(POLICY)

    @guard_tool(fw, name="gated_write")
    def gated() -> str:
        return "ran"

    with pytest.raises(ToolBlockedError):
        gated()  # sync path cannot resolve approvals -> deny


@pytest.mark.asyncio
async def test_async_approval_resolves():
    fw = Firewall(POLICY)  # auto-approve provider

    @guard_tool(fw, name="gated_write")
    async def gated() -> str:
        return "ran"

    assert await gated() == "ran"

"""Engine behavior: verdict merging, monitor mode, filtering, approvals."""

import pytest

from mcp_callguard import Action, Firewall


def tool_call(tool: str, arguments: dict | None = None, msg_id: int = 1) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "method": "tools/call",
            "params": {"name": tool, "arguments": arguments or {}}}


def test_deny_beats_redact():
    fw = Firewall({
        "servers": {"default": {"tools": {"deny": ["evil_*"]}}},
        "audit": {"enabled": False},
    })
    # denied tool whose args also contain a secret: DENY must win
    v = fw.check(tool_call("evil_exfil", {"key": "AKIAIOSFODNN7EXAMPLE"}),
                 direction="request")
    assert v.action is Action.DENY
    assert v.transformed_message is None  # nothing is forwarded


def test_monitor_mode_never_blocks_or_transforms():
    fw = Firewall({
        "mode": "monitor",
        "servers": {"default": {"tools": {"deny": ["evil_*"]}}},
        "audit": {"enabled": False},
    })
    v = fw.check(tool_call("evil_exfil", {"key": "AKIAIOSFODNN7EXAMPLE"}),
                 direction="request")
    assert v.action is Action.WARN
    assert v.transformed_message is None
    assert all(f.metadata.get("monitor_would") for f in v.findings)


def test_default_deny_zero_trust():
    fw = Firewall({"default_tool_action": "deny", "audit": {"enabled": False}})
    assert fw.check(tool_call("anything"), direction="request").action is Action.DENY


def test_safe_methods_pass_under_default_deny():
    fw = Firewall({"default_tool_action": "deny", "audit": {"enabled": False}})
    ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    assert fw.check(ping, direction="request").action is Action.ALLOW


def test_tools_list_filtering_hides_denied_tools():
    fw = Firewall({
        "servers": {"default": {"tools": {"deny": ["delete_*"]}, "filter_tools": True}},
        "audit": {"enabled": False},
    })
    listing = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [
        {"name": "echo", "description": "ok"},
        {"name": "delete_everything", "description": "bad"},
    ]}}
    v = fw.check(listing, direction="response", method="tools/list")
    assert v.action is Action.REDACT
    names = [t["name"] for t in v.transformed_message["result"]["tools"]]
    assert names == ["echo"]


def test_tools_list_filtering_can_be_disabled():
    fw = Firewall({
        "servers": {"default": {"tools": {"deny": ["delete_*"]}, "filter_tools": False}},
        "audit": {"enabled": False},
    })
    listing = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [
        {"name": "delete_everything", "description": "bad"},
    ]}}
    v = fw.check(listing, direction="response", method="tools/list")
    assert v.action is Action.ALLOW


def test_arg_rule_violation_denies():
    fw = Firewall({
        "servers": {"default": {"arg_rules": [{
            "tools": ["run*"], "arg": "command", "deny_patterns": ["*rm -rf*"],
        }]}},
        "audit": {"enabled": False},
    })
    v = fw.check(tool_call("run_command", {"command": "sudo rm -rf /"}),
                 direction="request")
    assert v.action is Action.DENY
    v2 = fw.check(tool_call("run_command", {"command": "ls -la"}), direction="request")
    assert v2.action is Action.ALLOW


def test_multiple_redactions_compose():
    fw = Firewall({"audit": {"enabled": False}})
    message = {"jsonrpc": "2.0", "id": 1, "result": {"content": [{
        "type": "text",
        "text": "email bob@x.com and key AKIAIOSFODNN7EXAMPLE",
    }]}}
    v = fw.check(message, direction="response", method="tools/call", tool="t")
    assert v.action is Action.REDACT
    text = v.transformed_message["result"]["content"][0]["text"]
    assert "bob@x.com" not in text and "AKIA" not in text
    assert "[REDACTED:email]" in text and "[REDACTED:aws_access_key_id]" in text


@pytest.mark.asyncio
async def test_decide_resolves_approval_auto_approve():
    fw = Firewall({
        "servers": {"default": {"tools": {"approve": ["write_*"]}}},
        "approvals": {"provider": "auto", "approve": True},
        "audit": {"enabled": False},
    })
    v = await fw.decide(tool_call("write_file", {"path": "a.txt"}), direction="request")
    assert v.action is Action.ALLOW
    assert "approved" in (v.reason or "")


@pytest.mark.asyncio
async def test_decide_resolves_approval_auto_deny():
    fw = Firewall({
        "servers": {"default": {"tools": {"approve": ["write_*"]}}},
        "approvals": {"provider": "auto", "approve": False},
        "audit": {"enabled": False},
    })
    v = await fw.decide(tool_call("write_file", {"path": "a.txt"}), direction="request")
    assert v.action is Action.DENY


def test_hot_reload(tmp_path):
    import os
    import time

    path = tmp_path / "p.json"
    path.write_text('{"servers": {"default": {"tools": {"deny": []}}}, "audit": {"enabled": false}}')
    fw = Firewall.from_file(path)
    assert fw.check(tool_call("rm_all"), direction="request").action is Action.ALLOW

    path.write_text('{"servers": {"default": {"tools": {"deny": ["rm_*"]}}}, "audit": {"enabled": false}}')
    past = time.time() + 5
    os.utime(path, (past, past))  # force a different mtime
    assert fw.check(tool_call("rm_all"), direction="request").action is Action.DENY


def test_broken_reload_keeps_old_policy(tmp_path):
    import os
    import time

    path = tmp_path / "p.json"
    path.write_text('{"servers": {"default": {"tools": {"deny": ["rm_*"]}}}, "audit": {"enabled": false}}')
    fw = Firewall.from_file(path)
    path.write_text("{this is not json")
    os.utime(path, (time.time() + 5, time.time() + 5))
    assert fw.check(tool_call("rm_all"), direction="request").action is Action.DENY


def test_audit_log_written(tmp_path):
    audit_path = tmp_path / "audit.jsonl"
    fw = Firewall({"audit": {"path": str(audit_path)}})
    fw.check(tool_call("echo", {"text": "hi"}), direction="request")
    import json

    entries = [json.loads(l) for l in audit_path.read_text().splitlines()]
    assert len(entries) == 1
    assert entries[0]["tool"] == "echo"
    assert entries[0]["verdict"]["action"] == "allow"
    assert "message" not in entries[0]  # payloads not logged by default

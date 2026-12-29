"""The audit log must not become a second place secrets are stored."""

import json

import pytest

from mcp_callguard import Action, Firewall
from mcp_callguard.audit import AuditLog
from mcp_callguard.types import Direction, Finding, MCPEvent, Verdict

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"  # AWS's documented example key
GITHUB_TOKEN = "ghp_" + "a1B2" * 9
KEY_BODY = "MIIFAKEKEYBODYFAKEKEYBODY"
PRIVATE_KEY = f"-----BEGIN PRIVATE KEY-----\n{KEY_BODY}\n-----END PRIVATE KEY-----"

ARG_RULE = {"servers": {"default": {"arg_rules": [
    {"tools": ["run"], "arg": "command", "deny_patterns": ["*rm -rf*"]},
]}}}


def tool_call(arguments: dict) -> dict:
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "run", "arguments": arguments}}


def check_and_read_log(tmp_path, policy, message, *, secrets_on=True, **kwargs):
    path = tmp_path / "audit.jsonl"
    inspectors = {**policy.get("inspectors", {}), "secrets": {"enabled": secrets_on}}
    fw = Firewall({**policy, "inspectors": inspectors, "audit": {"path": str(path)}})
    verdict = fw.check(message, **{"direction": "request", **kwargs})
    return verdict, path.read_text()


@pytest.mark.parametrize("secrets_on", [True, False])
@pytest.mark.parametrize("mode", ["enforce", "monitor"])
@pytest.mark.parametrize("value, leaked", [
    (f"rm -rf / {AWS_KEY}", AWS_KEY),
    ({"c": "rm -rf /", "k": AWS_KEY}, AWS_KEY),
    # the 200-char evidence limit falls inside the token
    ("rm -rf " + "x" * 170 + " " + GITHUB_TOKEN, GITHUB_TOKEN[:12]),
    (f"rm -rf / {PRIVATE_KEY}", KEY_BODY),
], ids=["string", "nested", "cut-mid-token", "private-key-body"])
def test_arg_rule_evidence_is_masked(tmp_path, value, leaked, mode, secrets_on):
    verdict, log = check_and_read_log(
        tmp_path, {**ARG_RULE, "mode": mode}, tool_call({"command": value}),
        secrets_on=secrets_on)
    assert verdict.action is (Action.DENY if mode == "enforce" else Action.WARN)
    evidence = next(f.evidence for f in verdict.findings if f.category == "arg_rule")
    assert leaked not in evidence  # also what approval webhooks receive
    assert "rm -rf" in evidence  # still useful to whoever reads the log
    assert leaked not in log


@pytest.mark.parametrize("arguments, category", [
    ({"url": f"http://169.254.169.254/?k={AWS_KEY}"}, "egress"),
    ({"path": f"/home/u/.ssh/{AWS_KEY}"}, "protected_path"),
])
def test_inspector_evidence_is_masked_without_secrets_inspector(tmp_path, arguments, category):
    policy = {"inspectors": {"filesystem": {"protected_paths": ["**/.ssh/**"]}}}
    verdict, log = check_and_read_log(tmp_path, policy, tool_call(arguments), secrets_on=False)
    finding = next(f for f in verdict.findings if f.category == category)
    assert AWS_KEY not in json.dumps(finding.to_dict())
    assert AWS_KEY not in log


def test_redacted_message_text_is_not_logged(tmp_path):
    message = {"jsonrpc": "2.0", "id": 1, "result": {"content": [
        {"type": "text", "text": f"merger closes friday {AWS_KEY}"}]}}
    verdict, log = check_and_read_log(
        tmp_path, {}, message, direction="response", method="tools/call")
    # the redaction itself still works...
    text = verdict.transformed_message["result"]["content"][0]["text"]
    assert text == "merger closes friday [REDACTED:aws_access_key_id]"
    # ...but the surrounding payload stays out of the log
    assert "merger" not in log
    assert AWS_KEY not in log


def test_audit_log_scrubs_findings_from_custom_inspectors(tmp_path):
    path = tmp_path / "audit.jsonl"
    finding = Finding(inspector="custom", category="x", message=f"saw {AWS_KEY}",
                      evidence=AWS_KEY, metadata={"nested": [{"raw": AWS_KEY}]})
    AuditLog({"path": str(path)}).record(
        MCPEvent(direction=Direction.REQUEST, message={}),
        Verdict(action=Action.DENY, findings=[finding], reason=f"saw {AWS_KEY}"))
    log = path.read_text()
    assert AWS_KEY not in log
    assert "[REDACTED:aws_access_key_id]" in log
    assert finding.evidence == AWS_KEY  # the caller's object is not mutated

"""The starter policies from ``cli.PROFILES`` as plain data, for `init` without pyyaml.

JSON has no comments, so the YAML versions stay the documented ones.
tests/test_cli_init.py fails if the two ever differ.
"""

from __future__ import annotations

from typing import Any

JSON_PROFILES: dict[str, dict[str, Any]] = {
    "monitor": {
        "version": 1,
        "mode": "monitor",
        "default_tool_action": "allow",
        "inspectors": {
            "secrets": {"enabled": True},
            "pii": {"enabled": True},
            "prompt_injection": {"enabled": True, "sensitivity": "high"},
            "tool_integrity": {"enabled": True},
            "filesystem": {"enabled": True},
            "egress": {"enabled": True},
            "limits": {"enabled": True},
            "taint": {"enabled": True}
        },
        "audit": {"path": "~/.mcp-callguard/audit.jsonl"}
    },
    "balanced": {
        "version": 1,
        "mode": "enforce",
        "default_tool_action": "allow",
        "servers": {
            "default": {
                "tools": {
                    "deny": [],
                    "approve": []
                },
                "filter_tools": True
            }
        },
        "inspectors": {
            "secrets": {"enabled": True, "action": "redact"},
            "pii": {"enabled": True, "action": "redact", "entities": ["email", "ssn", "credit_card"]},
            "prompt_injection": {"enabled": True, "action": "deny", "sensitivity": "medium"},
            "tool_integrity": {"enabled": True, "action": "deny"},
            "filesystem": {"enabled": True, "action": "deny"},
            "egress": {"enabled": True, "action": "deny", "block_private_ips": True},
            "limits": {"enabled": True},
            "taint": {"enabled": True, "action": "require_approval"},
            "rate_limit": {"enabled": False}
        },
        "approvals": {"provider": "cli", "timeout_seconds": 120, "remember_seconds": 300},
        "audit": {"path": "~/.mcp-callguard/audit.jsonl"}
    },
    "strict": {
        "version": 1,
        "mode": "enforce",
        "default_tool_action": "deny",
        "servers": {
            "default": {
                "tools": {
                    "allow": ["get_*", "list_*", "search_*", "read_*"],
                    "approve": ["create_*", "update_*", "write_*", "send_*"],
                    "deny": ["delete_*", "drop_*", "*admin*"]
                },
                "filter_tools": True,
                "arg_rules": []
            }
        },
        "inspectors": {
            "secrets": {"enabled": True, "action": "deny"},
            "pii": {"enabled": True, "action": "redact", "entities": ["email", "ssn", "credit_card", "phone"]},
            "prompt_injection": {"enabled": True, "action": "deny", "sensitivity": "high"},
            "tool_integrity": {"enabled": True, "action": "deny"},
            "filesystem": {"enabled": True, "action": "deny"},
            "egress": {"enabled": True, "action": "deny", "block_private_ips": True, "allow_domains": []},
            "limits": {"enabled": True, "max_request_bytes": 262144, "max_response_bytes": 1048576},
            "taint": {"enabled": True, "action": "deny"},
            "rate_limit": {"enabled": True, "per_tool": "30/minute", "per_session": "300/hour"}
        },
        "approvals": {"provider": "webhook", "webhook_url": "http://localhost:9000/approve", "timeout_seconds": 120},
        "audit": {"path": "~/.mcp-callguard/audit.jsonl"}
    }
}

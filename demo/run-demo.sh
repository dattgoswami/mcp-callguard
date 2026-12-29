#!/bin/sh
# mcp-callguard — the 5-minute demo, as one runnable script.
# Offline, non-interactive, exits 0. Run: sh demo/run-demo.sh
set -eu

cd "$(dirname "$0")/.."
PY="${PY:-python3}"
export PYTHONPATH=src

TMP=$(mktemp -d "${TMPDIR:-/tmp}/mcpcg-demo.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
AUDIT="$TMP/audit.jsonl"

cat > "$TMP/policy.json" <<POLICY
{
  "mode": "enforce",
  "servers": {
    "default": {
      "tools": {"deny": ["delete_*"]},
      "filter_tools": true
    }
  },
  "inspectors": {
    "secrets": {"enabled": true, "action": "redact"},
    "prompt_injection": {"enabled": true, "action": "deny"},
    "rate_limit": {"enabled": false}
  },
  "approvals": {"provider": "auto", "approve": false},
  "audit": {"path": "$AUDIT"}
}
POLICY

say() { printf '\n============================================================\n== %s\n============================================================\n' "$*"; }

say "[0:00] install — not on PyPI; this runs straight from source"
$PY -m mcp_callguard.cli --version
echo "(zero-dependency core: PYTHONPATH=src is the whole install)"

say "[0:30] the policy — deny delete_*, redact secrets, block injections, audit everything"
$PY -m mcp_callguard.cli check --policy "$TMP/policy.json"

say "[1:00] wrap a live stdio MCP server and attack it through the firewall"
$PY examples/stdio_wrap_fake_server.py

say "[3:30] one poisoned tool result, judged in isolation — the verdict, as JSON"
rc=0; $PY -m mcp_callguard.cli simulate --policy "$TMP/policy.json" \
  --direction response --session demo examples/messages/injected-result.json || rc=$?
[ "$rc" -eq 3 ] || { echo "DEMO-FAIL: expected deny (exit 3), got $rc"; exit 1; }
echo "(exit code 3 = denied — scriptable, like grep)"

say "[4:20] the audit line — that denial is already on the record"
$PY -m mcp_callguard.cli audit tail --path "$AUDIT"

say "[5:00] recap"
echo "wrapped server: denied tool never executed, secret redacted both ways,"
echo "injected reply blocked ('Blocked by MCP Callguard: ...'), and every"
echo "decision on an append-only ledger."

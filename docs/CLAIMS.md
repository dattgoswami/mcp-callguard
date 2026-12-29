# CLAIMS — every capability claim, mapped to code

Each row pairs a claim made in the docs with the file that implements it (or
the test that proves it end-to-end). If a claim has no row here, treat it as
unproven and file a bug. To verify a row: open the file; to verify the behavior: run
`PYTHONPATH=src .venv/bin/python -m pytest -q tests` (95 tests) and the
runnable examples in `examples/`.

Version claimed: 0.1.0 beta. Not yet on PyPI — install from source.

## The pipeline

| Claim | Where it lives |
|---|---|
| Every MCP message becomes one canonical event (message + direction + server + session + resolved method/tool) | src/mcp_callguard/types.py |
| Tool policy precedence is fixed: deny > approve > allow > default, with glob and re: patterns | src/mcp_callguard/engine.py |
| Argument rules deny/approve specific tool arguments by pattern | src/mcp_callguard/engine.py |
| Denied tools are filtered out of tools/list responses so the model never sees them | src/mcp_callguard/engine.py |
| Monitor mode logs what enforce would do and changes nothing | src/mcp_callguard/engine.py |
| Policies load from YAML or JSON with unknown keys rejected | src/mcp_callguard/config.py |
| Policy files hot-reload on change without a restart | src/mcp_callguard/firewall.py |
| Denials return as isError tool results the model can read and route around | src/mcp_callguard/jsonrpc.py |
| Append-only JSONL audit: one line per decision, payloads excluded by default, recognized secrets masked in findings | src/mcp_callguard/audit.py, src/mcp_callguard/inspectors/secrets.py |
| Per-session state: tool pins, tool owners, taint, rate windows | src/mcp_callguard/session.py |

## The nine inspectors

| Claim | Where it lives |
|---|---|
| Secret detection and redaction in both directions (known credential shapes + optional entropy check) | src/mcp_callguard/inspectors/secrets.py |
| PII detection and redaction: email, SSN, credit card on by default; phones and IPs opt-in | src/mcp_callguard/inspectors/pii.py |
| Prompt-injection heuristics: override language, role impersonation, invisible/obfuscated text, exfiltration lures, base64 blobs — tiered by sensitivity | src/mcp_callguard/inspectors/prompt_injection.py |
| Tool integrity: sha256 pinning, rug-pull drift detection, cross-server shadowing, lookalike names | src/mcp_callguard/inspectors/tool_integrity.py |
| Protected-path guard for filesystem-shaped arguments, glob-compatible with ferrum-gateway PathGuard | src/mcp_callguard/inspectors/filesystem.py |
| Egress control: URL scheme blocks, private/loopback IP blocks, domain allow/deny lists | src/mcp_callguard/inspectors/egress.py |
| Request/response byte caps against context flooding | src/mcp_callguard/inspectors/limits.py |
| Per-tool and per-session sliding-window rate limits | src/mcp_callguard/inspectors/rate_limit.py |
| Taint gate: after untrusted content enters a session, sensitive tools are denied or require approval (lethal-trifecta mitigation) | src/mcp_callguard/inspectors/taint.py |
| Content transformers run before detectors so later inspectors see already-redacted text | src/mcp_callguard/inspectors/_builtin.py |

## Deploy modes and integrations

| Claim | Where it lives |
|---|---|
| Stdio wrapper proxies any stdio MCP server, both directions, fail-closed on firewall-internal errors | src/mcp_callguard/proxy/stdio.py |
| HTTP reverse proxy with per-event SSE inspection, /v1/decide decision API, and ferrum-gateway wire conventions (-32001/-32002, x-mcp-callguard-rejection) | src/mcp_callguard/proxy/http.py |
| Guard any plain Python tool function with a decorator — no MCP transport required | src/mcp_callguard/integrations/generic.py |
| Guard an official mcp python-SDK ClientSession in-process | src/mcp_callguard/integrations/mcp_sdk.py |
| Human-in-the-loop approvals: cli, webhook, auto providers; a timed-out approval is a deny; grants remembered per (session, server, tool) with TTL | src/mcp_callguard/approvals/base.py |
| CLI surface: init, check, wrap, serve, simulate, audit tail/summary, inspectors | src/mcp_callguard/cli.py |

## Proven end-to-end

| Claim | Where it lives |
|---|---|
| A denied tool call never reaches the wrapped server | tests/test_stdio_proxy.py |
| A secret in tool arguments is scrubbed before it leaves the client side | tests/test_stdio_proxy.py |
| An injected server response is blocked before the model sees it | tests/test_stdio_proxy.py |
| HTTP proxy denial/redaction semantics under test | tests/test_http_proxy.py |
| Inspector detections under test | tests/test_inspectors.py |
| Policy precedence and arg rules under test | tests/test_engine.py |
| The whole suite runs offline against a purpose-built fake MCP server | tests/fake_server.py |

Claims deliberately **not** made: guaranteed catch rates, battle-tested
maturity, protection while in monitor mode, anomaly detection. See
[threat-model.md](threat-model.md) for what each mechanism does not cover.

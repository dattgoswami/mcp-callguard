# mcp-callguard

**An MCP-aware firewall / security gateway for AI agents.** One policy engine, four ways to deploy it — wrap any stdio MCP server with zero code changes, reverse-proxy HTTP MCP servers, embed in Python agent code, or serve policy decisions to an edge gateway (ferrum-gateway / pingora / Envoy-style).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/dattgoswami/mcp-callguard/main/docs/overview-dark.svg">
  <img alt="Tool calls and results both pass through tool policy, nine inspectors and a verdict before being forwarded, redacted, held for approval or blocked." src="https://raw.githubusercontent.com/dattgoswami/mcp-callguard/main/docs/overview-light.svg">
</picture>

Written in Python (3.10+) because that's where the agent ecosystem lives. The core has **zero dependencies** — no pydantic, no framework pins — so it embeds into any stack without version conflicts.

## Why

MCP gives agents real capabilities, and real capabilities mean real blast radius. The attack classes are well documented by now:

| Threat | What happens | Firewall counter |
|---|---|---|
| Prompt injection via tool results | A web page / issue / email tells your agent to exfiltrate data | `prompt_injection` heuristics + `taint` session gating |
| Tool poisoning / rug pull | A server changes a tool's description after you approved it | `tool_integrity` hash pinning |
| Tool shadowing | A second server advertises `send_email` to intercept calls | `tool_integrity` cross-server detection |
| Secret exfiltration | Credentials from context flow out through tool arguments | `secrets` scanning in *both* directions |
| Secret ingestion | A server dumps `.env` / keys into model context | `secrets` + `filesystem` protected paths |
| SSRF via fetch tools | "Please fetch http://169.254.169.254/…" | `egress` scheme/domain/private-IP rules |
| Runaway loops | Agent hammers a tool 500× | `rate_limit` sliding windows |
| The lethal trifecta | untrusted content + private data + exfil channel | `taint`: once untrusted content enters, dangerous tools require approval |

Heuristics are not a guarantee — that's why the design is **defense in depth**: structural rules (tool policy, taint gating, egress allowlists, approvals) backstop the scanners, and monitor mode + audit trail let you see everything before you enforce anything.

## Install

Nothing to install if you have [uv](https://docs.astral.sh/uv/): `uvx callguard-mcp` runs it. Or use pip:

```bash
pip install callguard-mcp             # zero-dependency core: stdio wrapper, JSON policies
pip install 'callguard-mcp[yaml]'     # + YAML policies
pip install 'callguard-mcp[http]'     # + HTTP reverse proxy and decision API
pip install 'callguard-mcp[all]'      # everything, incl. mcp SDK helpers
```

The PyPI package is `callguard-mcp`. It installs the `mcp-callguard` command. The similarly named
`mcp-call-guard` on PyPI is a different project.

## 60-second start

```bash
uvx callguard-mcp init                                # writes mcp-callguard.json (balanced profile)
uvx callguard-mcp check --policy mcp-callguard.json
```

With PyYAML installed, `init` writes a commented `mcp-callguard.yaml` instead.

### Mode 1 — wrap a stdio server (zero code changes)

Change one line in your MCP client config (`.mcp.json`, Claude Desktop, Cursor, …):

```jsonc
// before
{ "mcpServers": { "github": {
    "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"] } } }

// after
{ "mcpServers": { "github": {
    "command": "uvx",
    "args": ["callguard-mcp", "wrap", "--policy", "/absolute/path/to/mcp-callguard.json",
             "--server", "github",
             "--", "npx", "-y", "@modelcontextprotocol/server-github"] } } }
```

Everything the model sends and receives now passes through the policy engine. Denied tool calls come back as `isError` tool results (the model sees *why* and can adapt); denied listings are filtered so the model never sees forbidden tools.

### Mode 2 — HTTP reverse proxy (for streamable-HTTP MCP servers)

```bash
mcp-callguard serve --policy mcp-callguard.yaml \
    --route github=http://localhost:9101/mcp \
    --route files=http://localhost:9102/mcp \
    --listen 127.0.0.1:8848
```

Point clients at `http://127.0.0.1:8848/mcp/github`. JSON and SSE responses are inspected event-by-event. Run it standalone, or slot it into a gateway chain (see [ferrum-gateway / pingora integration](https://github.com/dattgoswami/mcp-callguard/blob/main/docs/gateway-integration.md)).

### Mode 3 — embedded in Python agent code

```python
from mcp_callguard import Firewall
from mcp_callguard.integrations import guard_tool

fw = Firewall.from_file("mcp-callguard.yaml")

@guard_tool(fw, server="local")
def run_query(sql: str) -> str:
    ...
```

Works with any framework whose tools are Python callables (LangChain, OpenAI Agents SDK, CrewAI, custom loops). Using the official `mcp` SDK directly:

```python
from mcp_callguard.integrations import guard_client_session

guarded = guard_client_session(session, fw, server="github")
tools = await guarded.list_tools()          # filtered + integrity-pinned
result = await guarded.call_tool("get_issue", {"id": 42})
```

### Mode 4 — decision API (policy sidecar for gateways)

```bash
mcp-callguard serve --policy p.yaml --route _unused=http://localhost:1/mcp
curl -s localhost:8848/v1/decide -d '{
  "message": {"jsonrpc":"2.0","id":1,"method":"tools/call",
               "params":{"name":"delete_repo","arguments":{}}},
  "direction": "request", "server": "github", "session_id": "run-42"
}'
# -> {"action":"deny","allowed":false,"reason":"...","findings":[...]}
```

Any gateway (ferrum-gateway, Envoy, nginx+lua, your own) can enforce verdicts without understanding MCP semantics itself.

## Policy

```yaml
version: 1
mode: enforce                  # or "monitor": log what WOULD happen, block nothing
default_tool_action: allow     # "deny" = zero-trust

servers:
  github:                      # logical name, matches --server / route name
    tools:
      allow: ["get_*", "list_*", "search_*"]
      approve: ["create_*", "push_*"]        # human-in-the-loop
      deny: ["delete_*"]                     # deny > approve > allow > default
    filter_tools: true         # hide denied tools from tools/list
    arg_rules:
      - tools: ["run_command"]
        arg: "command"
        deny_patterns: ["*rm -rf*", "*sudo *"]
        allow_patterns: ["git *", "ls*"]     # if set, args must match one

inspectors:
  secrets:          {enabled: true, action: redact}
  pii:              {enabled: true, action: redact, entities: [email, ssn, credit_card]}
  prompt_injection: {enabled: true, action: deny, sensitivity: medium}
  tool_integrity:   {enabled: true, action: deny}
  filesystem:       {enabled: true, action: deny}    # .env, .ssh, keys… (ferrum-compatible globs)
  egress:           {enabled: true, block_private_ips: true, allow_domains: []}
  limits:           {enabled: true, max_response_bytes: 4194304}
  taint:            {enabled: true, action: require_approval}
  rate_limit:       {enabled: false, per_tool: "30/minute"}

approvals:
  provider: cli                # cli | webhook | auto
  timeout_seconds: 120         # timeout ⇒ deny (fail closed)
  remember_seconds: 300        # "[a]lways" grants cached per session/tool

audit:
  path: ~/.mcp-callguard/audit.jsonl
```

Patterns are globs (`get_*`); prefix `re:` for regex. Policies hot-reload on file change. Start with `mcp-callguard init --profile monitor|balanced|strict`.

### Operating it

```bash
mcp-callguard simulate --policy p.yaml --direction request msg.json   # test one message
mcp-callguard audit tail            # recent decisions
mcp-callguard audit summary         # verdict/finding counts — run after monitor mode
mcp-callguard inspectors            # list built-ins (+ your plugins)
```

### Custom inspectors

```python
from mcp_callguard import register, Finding, Action, Severity
from mcp_callguard.inspectors import Inspector

@register("no_weekend_deploys")
class NoWeekendDeploys(Inspector):
    def inspect(self, event, session):
        import datetime
        if event.tool == "deploy" and datetime.date.today().weekday() >= 5:
            yield Finding(inspector=self.name, category="change_freeze",
                          message="no deploys on weekends", action=Action.DENY,
                          severity=Severity.HIGH)
```

Register via the `mcp_callguard.inspectors` entry-point group to ship inspectors as packages. Enable in policy: `inspectors: {no_weekend_deploys: {enabled: true}}`.

## Rollout path

1. **Monitor** — `mode: monitor`, run your agent normally, nothing is blocked.
2. **Review** — `mcp-callguard audit summary`: what would have been denied/redacted?
3. **Enforce** — flip to `mode: enforce`; tune `approve:` lists for the gray areas.

## Gateway integration (ferrum-gateway / pingora)

mcp-callguard speaks the same wire conventions as [ferrum-gateway](https://github.com/dattgoswami/ferrum-gateway)'s MCP governance layer: single JSON-RPC message per POST, HTTP 200 with JSON-RPC `error` for policy failures, shared error codes (`-32001 policy_denied`, `-32002 approval_required`, …), `x-ferrum-session-id` correlation, and an identical protected-path glob dialect. Chain them for defense in depth — coarse fast policy at the Rust edge, deep content inspection here. Details and topologies: [docs/gateway-integration.md](https://github.com/dattgoswami/mcp-callguard/blob/main/docs/gateway-integration.md).

## Design notes

- **Fail closed, with one exception**: firewall errors block the message and approval timeouts deny. An inspector that crashes does *not* block: it logs a high-severity `inspector_error` warning and the remaining inspectors still run (see [architecture](https://github.com/dattgoswami/mcp-callguard/blob/main/docs/architecture.md#fail-closed-decisions)).
- **Monitor mode changes nothing** — not even redaction — so audits reflect exact production behavior.
- **The audit log is not a secret store**: recognized secrets in findings are masked before they are written, even with the `secrets` inspector off. Findings can still quote short snippets, so a secret with no recognizable shape can appear. Full payloads are logged only with `log_payloads: true`, unmasked.
- **Sessions are first-class**: pinning, taint, rate windows are all per-session (`Mcp-Session-Id` / `x-ferrum-session-id` on HTTP, one session per stdio wrap).
- Architecture: [docs/architecture.md](https://github.com/dattgoswami/mcp-callguard/blob/main/docs/architecture.md). What it catches and what it does not: [docs/threat-model.md](https://github.com/dattgoswami/mcp-callguard/blob/main/docs/threat-model.md). Every claim mapped to code: [docs/CLAIMS.md](https://github.com/dattgoswami/mcp-callguard/blob/main/docs/CLAIMS.md).

## Roadmap

Not built yet, roughly in order of interest: an MCP server scanner, a red-team benchmark for the detectors, SIEM and Prometheus export, data-flow provenance finer than session-level taint, and credential injection so agents never hold secrets.

## Development

```bash
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/python -m pytest
```

## License

[Apache-2.0](https://github.com/dattgoswami/mcp-callguard/blob/main/LICENSE).

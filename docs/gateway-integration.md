# Gateway integration: ferrum-gateway & pingora

mcp-callguard is designed to compose with an edge gateway rather than replace it. This guide covers the concrete topologies for [ferrum-gateway](https://github.com/dattgoswami/ferrum-gateway) (a Pingora-based Rust gateway with its own MCP governance layer) and for raw [pingora](https://github.com/cloudflare/pingora) services. The split that works:

- **Rust edge (ferrum/pingora):** TLS, routing, load balancing, retries, circuit breaking, auth, coarse per-tool allow/deny — microsecond-fast, in-process.
- **Python firewall (this project):** deep content inspection — secrets/PII redaction, prompt-injection heuristics, tool integrity pinning, taint tracking, approvals — the parts that want the Python ecosystem and fast policy iteration.

## Shared wire conventions

mcp-callguard deliberately mirrors ferrum-gateway's MCP contract, so a denial looks identical to clients no matter which layer produced it:

| Convention | ferrum-gateway | mcp-callguard |
|---|---|---|
| One JSON-RPC message per POST, batches rejected | `-32600` | `-32600` |
| Policy denial | HTTP 200 + JSON-RPC error `-32001` | same (or `isError` tool result for `tools/call`) |
| Approval required | `-32002` | `-32002` |
| Protected path | `-32003` | same glob dialect (`*`, `**`, `?`), same argument keys (`path`, `file`, `file_path`, `filepath`, `cwd`, `workspace`, `directory`, `dir`, `paths[]`, `files[]`) |
| Session correlation | `x-ferrum-session-id`, `x-ferrum-run-id` | read + forwarded; also `Mcp-Session-Id` |
| Rejection marker | `x-ferrum-mcp-rejection` response header | `x-mcp-callguard-rejection` |
| Tool decision order | deny > approval > allow > default | identical (plus glob patterns) |

## Topology A — firewall behind ferrum (recommended start)

Ferrum stays the front door; the firewall becomes the MCP route's upstream; the real MCP server sits behind the firewall.

```
agent ──HTTP──▶ ferrum-gateway ──▶ mcp-callguard serve ──▶ real MCP server
                (TLS, auth,          (deep inspection,
                 rate limits,         redaction, taint,
                 coarse policy)       approvals, audit)
```

ferrum `gateway.toml`:

```toml
[[routes]]
id = "mcp-github"
kind = "mcp"
match.path_prefix = "/mcp"
match.methods = ["POST"]
upstreams = ["http://127.0.0.1:8848"]     # ← the firewall (exactly one upstream for mcp routes)

[mcp.policy]
default_action = "deny"                    # coarse gate at the edge
allow_tools = ["github/get_issue", "github/list_issues"]
```

firewall side:

```bash
mcp-callguard serve --policy policy.yaml \
    --route github=http://127.0.0.1:9400/mcp \
    --listen 127.0.0.1:8848
```

Notes:
- ferrum's MCP route POSTs the JSON-RPC body to its upstream root; the firewall accepts `POST /mcp` (single-route form) as well as `POST /mcp/{server}`.
- Defense in depth: a tool must pass ferrum's exact-match allowlist *and* the firewall's policy. Redaction/injection/taint checks happen only here.
- `x-ferrum-session-id` flows through, so firewall sessions align with ferrum's audit events.

## Topology B — firewall in front of ferrum

Use when you want the firewall to see traffic *before* any gateway transformation, or while ferrum adoption is still partial:

```
agent ──▶ mcp-callguard serve ──▶ ferrum-gateway (kind = "mcp") ──▶ MCP server
```

```bash
mcp-callguard serve --policy policy.yaml \
    --route tools=http://ferrum-host:8080/mcp \
    --listen 127.0.0.1:8848
```

The firewall propagates request headers upstream, so per-route auth (`auth = "api-key"`) at ferrum still works. Ferrum's `-32001..-32004` denials pass back through the firewall's response path untouched (they carry no tool content to redact).

## Topology C — observe-only audit sink for ferrum

ferrum's `[metering.tokengate]` sink batch-POSTs usage/decision events to `{endpoint}/v1/events`. The firewall exposes a compatible endpoint and folds those events into its own JSONL audit trail — one place to run `mcp-callguard audit summary`:

```toml
[metering.tokengate]
endpoint = "http://127.0.0.1:8848"   # firewall ingests ferrum's events
api_key = "unused-but-required"
```

This is non-blocking (ferrum fire-and-forgets), so it adds observability, not enforcement.

## Topology D — decision API (for a future ferrum remote-policy hook)

ferrum currently has no synchronous external-policy hook (a plugin runtime is an explicit non-goal), but each route reserves an `mcp_policy = "<name>"` config field. If/when a remote policy option lands (or in a fork), the natural shape is a blocking `reqwest` POST from `handle_mcp` to:

```
POST /v1/decide
{"message": {…jsonrpc…}, "direction": "request",
 "server": "github", "session_id": "<x-ferrum-session-id>"}

→ {"action": "deny" | "allow" | "redact" | "require_approval",
   "allowed": bool, "reason": "…", "findings": […],
   "transformed_message": {…} | null}
```

Contract details for the Rust side:
- `action: "redact"` ⇒ forward `transformed_message` instead of the original.
- `action: "require_approval"` with `resolve_approvals: true` in the request makes the firewall block on its approval provider and return the final allow/deny; without it, map to ferrum's `-32002`.
- Treat transport errors / timeouts as deny (fail closed) or fall back to local `[mcp.policy]` — strict/lenient, same knob philosophy as the tokengate sink.

## Raw pingora services

For a hand-rolled `pingora-proxy` service (no ferrum), two options:

1. **Chain hop** (no Rust changes): route MCP traffic to `mcp-callguard serve` as a normal HTTP upstream, exactly like topology A. SSE/streaming responses pass through the firewall's event-by-event inspector.
2. **Decision callout**: in your `ProxyHttp::request_filter`, buffer the JSON-RPC body (MCP requests are small; enforce a body limit first), POST it to `/v1/decide`, and short-circuit a 200 + JSON-RPC error response on deny — mirroring the HTTP-200-carries-failure convention so intermediaries never retry policy denials.

## stdio at the edge of the mesh

Gateway topologies cover HTTP MCP servers. For the (still very common) stdio servers launched by desktop clients and CLI agents, the same policy file works with the wrapper — keep one `policy.yaml` in the repo and use it in both places:

```jsonc
{ "mcpServers": { "github": {
    "command": "mcp-callguard",
    "args": ["wrap", "--policy", "policy.yaml", "--server", "github",
             "--", "npx", "-y", "@modelcontextprotocol/server-github"] } } }
```

Because tool patterns are globs, a single `servers.github` policy block governs the tool surface identically whether traffic arrives via stdio wrap or the HTTP proxy behind ferrum.

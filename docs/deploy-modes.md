# Deploy modes

Four ways to put the same policy engine between an agent and its tools. One
policy file, one audit format, one decision pipeline
([architecture.md](architecture.md)) — the mode only decides where the
checkpoint physically sits.

| # | Mode | Command / API | Needs | Transport |
|---|------|---------------|-------|-----------|
| 1 | **Stdio wrapper** | `mcp-callguard wrap --policy p.yaml -- <server cmd>` | core (zero deps) | newline JSON-RPC over stdio |
| 2 | **HTTP reverse proxy** | `mcp-callguard serve --policy p.yaml --route name=url` | `[http]` extra | streamable HTTP, JSON + SSE |
| 3 | **Embedded** | `@guard_tool(fw, …)` / `guard_client_session(session, fw)` | core (zero deps) | none — in-process |
| 4 | **Edge decision API** | `POST /v1/decide` on the `serve` app | `[http]` extra | ext-authz style JSON |

## 1. Stdio wrapper — when the client launches the server

The client launches the firewall instead of the real server; the firewall
launches the real server as its child and sits on both pipes. Zero code
changes — it's a one-line swap in `.mcp.json` / `claude_desktop_config.json`
([examples/client-configs.md](../examples/client-configs.md)).

**Use when:** Claude Code / Claude Desktop / Cursor / any stdio MCP client
runs local servers. This is the mode to start with.

**Semantics worth knowing:** blocked requests never reach the server; blocked
responses are substituted with an `isError` tool result the model can read;
non-JSON lines pass through untouched; a firewall-internal error blocks
rather than passes (fail closed). Runnable offline demo:
`examples/stdio_wrap_fake_server.py`.

## 2. HTTP reverse proxy — when the server is remote

Point the client at the proxy, the proxy at the upstream MCP endpoint:

```bash
mcp-callguard serve --policy policy.yaml \
    --route linear=https://mcp.linear.app/mcp --listen 127.0.0.1:8848
# client → http://127.0.0.1:8848/mcp/linear
```

**Use when:** servers speak streamable HTTP, or you want one checkpoint (and
one audit log) in front of a fleet of remote servers rather than a wrapper
per client.

**Semantics worth knowing:** one JSON-RPC message per POST; denials are
HTTP 200 with a JSON-RPC error (`-32001`/`-32002`) plus an
`x-mcp-callguard-rejection` header, so intermediaries never retry a denial; SSE
streams are inspected event by event; sessions key off `Mcp-Session-Id`.
Needs the `http` extra: `pip install -e '.[http]'` from a checkout (not on
PyPI). `examples/reverse_proxy_fake_server.py` demonstrates this mode's
exact decision flow offline with a stdlib-only stand-in proxy.

## 3. Embedded — when you own the agent's Python

No proxy hop, no subprocess: guard the tool functions (any framework —
LangChain, OpenAI Agents SDK, CrewAI, custom loops) or an official
`mcp`-SDK `ClientSession` directly.

```python
from mcp_callguard import Firewall
from mcp_callguard.integrations import guard_tool

fw = Firewall.from_file("policy.yaml")

@guard_tool(fw, name="fetch_url")
def fetch_url(url: str) -> str: ...
```

**Use when:** you're writing the agent yourself and want the checkpoint with
zero infrastructure. The zero-dependency core embeds without version
conflicts. Runnable demo: `examples/embedded_agent.py`.

**Trade-off:** the firewall sees only the calls you guard — nothing else in
the process.

## 4. Edge decision API — when enforcement lives elsewhere

An edge gateway (ferrum-gateway/pingora, Envoy-style ext-authz) keeps
terminating the traffic and asks the firewall for verdicts:

```bash
curl -s localhost:8848/v1/decide -d '{"message": {...}, "direction": "response"}'
# → {"action": "deny", "allowed": false, "reason": "...", "findings": [...]}
```

**Use when:** you already run a gateway at the edge and want deep content
inspection (redaction, injection heuristics, taint, approvals) as a policy
brain behind it. Wire conventions are deliberately shared with
ferrum-gateway — same error codes, same denial shape — see
[gateway-integration.md](gateway-integration.md) for the topologies.

## Choosing

- Local stdio servers, no code changes → **1**
- Remote HTTP servers, or one checkpoint for many servers → **2**
- Your own Python agent, no infra → **3**
- Existing edge gateway needs a policy brain → **4**

Modes compose: a team commonly ships 3 for its in-house agent, 1 for
developers' desktop clients, and 2+4 at the platform edge — all on the same
policy file.

# Architecture

## The pipeline

Every MCP JSON-RPC message — in either direction — flows through the same pipeline regardless of how the firewall is deployed (stdio wrapper, HTTP proxy, embedded, decision API):

```
raw JSON-RPC ──▶ MCPEvent ──▶ tool policy ──▶ inspectors ──▶ merge ──▶ Verdict
                (canonical      (deny >         (ordered,      (highest    allow /
                 view +          approve >       progressive    action      warn /
                 session         allow >         redaction)     wins)       redact /
                 context)        default)                                   require_approval /
                                                                            deny
```

- **`MCPEvent`** (`types.py`) is the canonical unit: message + direction + server + session + resolved method/tool. Proxies back-fill `method`/`tool` for responses by tracking request ids, so a `tools/call` *result* knows which tool produced it.
- **Tool policy** (`engine.py`) evaluates `deny > approve > allow > default` — deliberately the same ordering as ferrum-gateway's `McpPolicyEngine` — plus per-server argument rules.
- **Inspectors** (`inspectors/`) each return `Finding`s; they never block traffic themselves. An inspector can attach a `replacement` for its finding's location; the engine applies replacements between inspectors, so later scanners see already-redacted text.
- **Merge**: the highest-ranked finding action wins (`allow < warn < redact < require_approval < deny`). Transformations survive through `require_approval` (an approved message still ships redacted) and are discarded on `deny`.
- **Verdict** carries the action, findings (recognized secrets masked in evidence), and the transformed message if any.

## Session state

A `SessionState` (per agent run) accumulates:

- **pinned tools** — sha256 of `(name, description, inputSchema)` per `(server, tool)`, for rug-pull detection
- **tool owners** — which servers advertise which names, for shadowing detection
- **taint** — whether untrusted content has entered the context, and why
- **rate windows / call counters**

Stdio wrapping has exactly one session. HTTP mode keys sessions off `Mcp-Session-Id` / `x-ferrum-session-id` / `x-session-id` headers (falling back to client IP). Embedded mode takes an explicit `session_id`.

## Threat model

What the firewall is designed to counter, and what it is not:

**In scope**

1. **Malicious/compromised MCP servers** — poisoned tool descriptions, rug pulls, shadowing, oversized/injected results, credential leaks in results.
2. **Malicious content reaching benign tools** — prompt injection in web pages, issues, emails, files; SSRF-shaped fetch requests; exfiltration lures.
3. **Compromised or confused agents** — an injected model trying to call dangerous tools, exfiltrate secrets through arguments, touch protected paths, or hammer tools in loops.
4. **Operator error** — over-broad tool surfaces (fixed with `filter_tools` + zero-trust `default_tool_action: deny`), no audit trail (JSONL always on by default).

**Out of scope (by design)**

- **Sandboxing.** The firewall inspects *protocol traffic*; it cannot constrain what a server binary does on its own host. Pair it with OS/container sandboxes.
- **Path resolution.** The protected-path guard is a policy hint over argument strings (like ferrum's PathGuard) — it does not resolve symlinks or `..`, because the filesystem may belong to another machine.
- **Perfect injection detection.** Heuristics catch the common shapes; the *structural* defenses (taint gating, egress allowlists, approvals, zero-trust tool lists) are what bound the damage from what the heuristics miss.

## Fail-closed decisions

- An inspector that raises produces a high-severity `inspector_error` finding (warn) rather than silently vanishing; the message continues through remaining inspectors.
- A firewall-level error in a proxy blocks the message and reports why.
- Approval timeout or missing tty ⇒ deny.
- A policy file that fails hot-reload keeps the previous policy (fail-*open* toward the old rules, never toward no rules) with a stderr warning.
- Un-parseable oversized lines in stdio mode are dropped, not forwarded.

## Why the core has zero dependencies

Agent frameworks pin conflicting versions of pydantic, httpx, and friends. The firewall core is stdlib-only (dataclasses, re, asyncio, urllib) precisely so installing it can never break a host application. YAML (`pyyaml`), the HTTP proxy (`starlette`/`uvicorn`/`httpx`) and the MCP SDK helper are opt-in extras; JSON policies and the stdio wrapper work with nothing installed.

## Extension points

- **Custom inspectors** — subclass `Inspector`, decorate with `@register("name")`, or ship via the `mcp_callguard.inspectors` entry-point group. Enable/configure them in the policy `inspectors:` block (unknown names fail policy validation loudly).
- **Approval providers** — implement `ApprovalProvider.request()`; built-ins: `auto`, `cli` (/dev/tty), `webhook`.
- **Decision API** — `POST /v1/decide` lets non-Python enforcement points (Rust/Go gateways) consume verdicts.
- **Audit sink** — `POST /v1/events` ingests ferrum-gateway/tokengate-shaped events so gateway-layer and firewall-layer decisions land in one JSONL trail.

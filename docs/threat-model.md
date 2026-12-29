# Threat model

What mcp-callguard defends against, mechanism by mechanism — and, just as
deliberately, what each mechanism does **not** cover. Inspectors are patterns
and heuristics, not a model that understands intent; this is one layer of
defense in depth, not the last one.

**Scope.** The firewall sees MCP JSON-RPC traffic that crosses it — requests
and responses, both directions, per session. It does not see traffic that
never touches MCP: an agent's direct HTTP calls from its own code, its
filesystem access outside MCP tools, or anything inside the model itself. In
embedded mode it sees exactly the tool functions you guarded, nothing else.

## Prompt injection — inspector `prompt_injection`

Untrusted content (a web page, a ticket note, a tool description) carries
instructions the model obeys as if they were yours.

**Catches:** the classic shapes, in tiers — imperative override language
("ignore previous instructions"), role/system impersonation ("you are now",
`<system>`, fake headers), invisible/obfuscated text (zero-width characters,
bidi overrides, Unicode tag characters, ANSI escapes — stripped before later
inspectors run), exfiltration lures (markdown images/links templating context
into URLs), and large opaque base64 blobs. Sensitivity is tunable
(`low`/`medium`/`high`); every finding also taints the session (below).

**Does not:** understand meaning. A novel phrasing, another language, or
instructions that read like plausible content can pass. That is exactly why
findings taint the session instead of the firewall calling the job done.

## Tool poisoning, rug pulls, shadowing — inspector `tool_integrity`

A server changes a tool's description after you trusted it, or a second
server advertises a lookalike tool to intercept calls.

**Catches:** per-session pinning — sha256 of `(name, description,
inputSchema)` per `(server, tool)` — so post-approval drift ("rug pull") is
flagged; cross-server name shadowing; lookalike names.

**Does not:** vet the *first* version it sees — pinning is trust-on-first-use.
A tool whose initial description is already malicious sails through integrity
checking (the injection heuristics still scan it as content). Pins live in
per-session memory; a fresh session re-trusts.

## Secret exfiltration — inspector `secrets`

A credential moves where it shouldn't: out of a tool result into the model's
context, or out of the context into a tool argument.

**Catches:** known credential shapes (AWS keys, connection strings, tokens,
whole private-key blocks) in both directions, plus an optional entropy check; default action is
redaction (`[REDACTED:kind]`), and recognized secrets are masked in audit
evidence even when this inspector is disabled.

**Does not:** recognize secrets with no recognizable shape, secrets split
across multiple messages or strings (such as a chunk of a private key without
its `BEGIN` line), or secrets inside encodings/encryption it doesn't
unwrap. The same limits apply to snippets quoted in the audit log.
Pattern-based redaction is a seatbelt, not a vault.

## PII — inspector `pii`

**Catches:** emails, SSNs, credit cards by default (low false-positive set);
phones and IPs opt-in. Redacts or denies.

**Does not:** free-text names, addresses, or context-dependent identifiers —
this is regex-class detection, not entity recognition.

## SSRF and egress — inspector `egress`

A tool argument points a fetch at cloud metadata, an internal service, or a
non-HTTP scheme.

**Catches:** URLs inside tool-call arguments — non-HTTP schemes (`file://`,
`gopher://`, …), private/loopback/metadata IP literals, and domains outside
your allowlist (empty allowlist = any public domain).

**Does not:** resolve DNS or follow redirects. A public hostname that
*resolves* to a private address (DNS rebinding) or a redirect chain that ends
at metadata passes this layer — pair it with egress controls at the network
level. It also only sees URLs that appear in arguments the firewall inspects.

## Context flooding and runaway loops — inspectors `limits`, `rate_limit`

**Catches:** oversized requests/responses (byte caps — oversized results are
a context-flooding vector), and per-tool / per-session sliding-window rate
limits for runaway agent loops or bulk exfiltration by repeated calls
(`rate_limit` ships disabled; opt in with e.g. `per_tool: "30/minute"`).

**Does not:** share state across processes. Windows and counters are
in-process memory — a fleet of agent processes is not jointly limited, and a
restart resets the clock.

## The lethal trifecta — inspector `taint`

An agent with (1) exposure to untrusted content, (2) private data or
dangerous capabilities, and (3) an exfiltration channel can be fully
compromised by content alone. The taint gate breaks the chain between (1)
and (2)/(3).

**Catches:** once untrusted content enters the session (an injection finding,
by default), calls to sensitive tools are denied or routed to human approval
— even when the specific call looks harmless. This is structural: it does not
need to recognize the attack, only remember the exposure.

**Does not:** track provenance per string — taint is session-coarse, so one
hostile page locks down sensitive tools for the rest of the session (that is
the point, but it is a blunt instrument). The `restricted_tools` list has
sane defaults plus your globs; a dangerous tool it doesn't match isn't gated.
Taint state is per-process memory, like all session state.

## Approvals and fail-closed behavior

`REQUIRE_APPROVAL` parks the message and asks a human (`cli`), an endpoint
(`webhook`), or a fixed answer (`auto`). A timed-out approval is a **deny** —
fail closed. In the stdio proxy, a firewall-internal error blocks the message
rather than waving it through. Approved grants can be remembered per
(session, server, tool) for a TTL.

## What the firewall does not attempt — at all

- **It is not a guarantee.** Heuristics miss; treat it as one checkpoint in
  defense in depth.
- **It does not sandbox the server.** It inspects messages, not the server's
  process, filesystem, or network side effects.
- **It does not protect you in monitor mode.** Monitor changes nothing by
  design — that is the safe-adoption path, not protection.
- **It is not an anomaly detector.** No ML, no learning: it enforces exactly
  the policy you wrote.
- **It cannot see around the protocol.** Anything that bypasses MCP bypasses
  the firewall.

Every "catches" claim above maps to a source file in
[CLAIMS.md](CLAIMS.md); the mechanics are in
[architecture.md](architecture.md).

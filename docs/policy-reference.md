# Policy reference

Policies are YAML (`pip install -e '.[yaml]'` from a checkout) or JSON. Every key is optional; unknown keys are rejected at load time. Patterns everywhere are shell globs (`fnmatch`), or regex with a `re:` prefix.

## Root

| Key | Default | Meaning |
|---|---|---|
| `version` | `1` | schema version |
| `mode` | `enforce` | `enforce` acts on findings; `monitor` logs what *would* happen and changes nothing (no blocking, no redaction) |
| `default_tool_action` | `allow` | verdict for a `tools/call` matching no list: `allow` \| `deny` \| `require_approval`. `deny` = zero trust |
| `servers` | `{}` | per-server policy, keyed by logical name (see below) |
| `inspectors` | `{}` | per-inspector config, keyed by inspector name |
| `limits` | `{}` | reserved |
| `approvals` | `{}` | approval provider config |
| `audit` | `{}` | audit log config |

The logical server name comes from `--server` (stdio wrap), the route name (HTTP serve), or the `server=` argument (embedded). A server block named `default` applies to any server without its own block.

## `servers.<name>`

| Key | Default | Meaning |
|---|---|---|
| `tools.allow` | `[]` | patterns explicitly allowed |
| `tools.deny` | `[]` | patterns denied — beats everything |
| `tools.approve` | `[]` | patterns requiring approval — beats allow |
| `default_tool_action` | inherit root | per-server override |
| `filter_tools` | `true` | remove denied tools from `tools/list` responses |
| `arg_rules` | `[]` | argument constraints (below) |

Decision order (identical to ferrum-gateway): **deny > approve > allow > default**.

### `arg_rules[]`

```yaml
arg_rules:
  - tools: ["run_command", "exec*"]   # default ["*"]
    arg: "command"                    # required: argument name
    deny_patterns: ["*rm -rf*"]       # any match ⇒ violation
    allow_patterns: ["git *", "ls*"]  # if non-empty, value must match one
    action: deny                      # verdict on violation (default deny)
```

## `inspectors.<name>`

Every inspector accepts `enabled: bool`. Built-ins and their options:

### `secrets` — on by default
Detects AWS/GitHub/GitLab/Slack/Anthropic/OpenAI/Google/Stripe/npm/PyPI/HuggingFace tokens, private-key blocks, JWTs, bearer headers, credentialed connection strings, plus entropy-gated `key = "…"` assignments. Both directions.
`action: redact|deny|warn` (default `redact`) · `entropy_check: true` · `entropy_threshold: 3.8` · `directions: [request, response]`

### `pii` — on by default
`action` (default `redact`) · `entities:` any of `email`, `ssn`, `credit_card` (Luhn-validated), `phone`, `ipv4` (default: first three) · `directions`

### `prompt_injection` — on by default
Scans content entering model context (responses, tool descriptions). Detects instruction overrides, role/system impersonation, system-prompt probes, "don't tell the user" coercion, exfiltration lures, zero-width/bidi/Unicode-tag/ANSI hidden text, large base64 blobs.
`action: deny|redact|warn` (default `deny`; hidden characters are strippable with `redact`) · `sensitivity: low|medium|high` (default `medium`; low-confidence patterns never hard-block) · `scan_requests: false` · `taint_session: true`

### `tool_integrity` — on by default
Pins each tool's `(name, description, inputSchema)` hash on first sight per session; flags mid-session definition drift (rug pull), cross-server name collisions (shadowing), and near-identical names (lookalikes, warn-only).
`action: deny|warn` (default `deny`) · `detect_shadowing: true` · `detect_lookalikes: true`

### `filesystem` — on by default
Ferrum-compatible protected-path guard over path-shaped arguments (`path`, `file`, `file_path`, `filepath`, `cwd`, `workspace`, `directory`, `dir`, `paths[]`, `files[]`; glob dialect `*` `**` `?` where only `**` crosses `/`).
`protected_paths:` (default: `.env*`, `.git`, `.ssh`, `.aws`, `.kube`, `.gnupg`, key files, `*secret*`, `credentials*`) · `action: deny|require_approval|warn`

### `egress` — on by default
Checks URLs in `tools/call` arguments and `resources/read` URIs.
`allowed_schemes: [http, https]` · `block_private_ips: true` (loopback, RFC1918, link-local, cloud metadata endpoints) · `deny_domains: []` · `allow_domains: []` (empty = any public domain; non-empty = allowlist) · `action: deny|warn`

### `limits` — on by default
`max_request_bytes: 1048576` · `max_response_bytes: 4194304` (0 disables) · `action: deny|warn`

### `taint` — on by default
Structural "lethal trifecta" gate. The session becomes *tainted* when prompt-injection heuristics fire (high severity) or when a tool matching `untrusted_tools` returns content. Once tainted, calls to `restricted_tools` get `action`.
`action: require_approval|deny|warn` (default `require_approval`) · `restricted_tools:` (default: exec/shell/delete/send/write/deploy/payment-shaped globs) · `untrusted_tools:` (default: fetch/browse/search/download-shaped globs) · `taint_on_untrusted_tools: true`

### `rate_limit` — **off** by default
`per_tool: "30/minute"` · `per_session: "300/hour"` · `max_calls_per_session: 500` · `action: deny|warn`

## `approvals`

| Key | Default | Meaning |
|---|---|---|
| `provider` | `auto` | `auto` \| `cli` \| `webhook` |
| `approve` | `false` | (`auto` only) approve everything vs deny everything |
| `timeout_seconds` | `120` | timeout ⇒ deny |
| `webhook_url` | — | (`webhook`) POST target; reply `{"approved": bool, "remember": bool}` |
| `webhook_headers` | `{}` | extra headers (auth) |
| `remember_seconds` | `300` | TTL for remembered grants per (session, server, tool) |

## `audit`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | |
| `path` | `~/.mcp-callguard/audit.jsonl` | file path, or `-` for stderr |
| `log_payloads` | `false` | include full messages (debug only — the trail is redaction-safe without it) |

## Custom inspectors

Any inspector registered via `@mcp_callguard.register("name")` in imported code, or through the `mcp_callguard.inspectors` entry-point group, is configured the same way: `inspectors: {name: {enabled: true, your_option: ...}}`. Options arrive as the inspector's `self.config`. Naming an inspector that doesn't exist fails `mcp-callguard check` — typos can't silently disable scanning.

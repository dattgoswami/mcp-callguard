# Quickstart

> **Install from source (below).** This project is **not on PyPI**. `pip
> install mcp-firewall` installs a different, unrelated project. The core has
> zero dependencies, so from a checkout, "install" can be as small as putting
> `src/` on `PYTHONPATH`.

## 0 → blocked, in about 60 seconds (no install at all)

From a checkout of this repository:

```bash
PYTHONPATH=src python3 examples/embedded_agent.py
```

What you just watched, in order:

1. a benign `shell` call pass on a clean session,
2. an AWS key **redacted** out of a tool result before the model sees it,
3. a prompt injection in a fetched page **denied** — and the session marked tainted,
4. a harmless-looking `shell` call **gated** afterwards (the taint rule: untrusted
   content in, dangerous tools locked),
5. `sudo rm -rf /` **denied outright** by an argument rule.

Every denial prints `Blocked by MCP Firewall: <reason>` — the same string an
agent would receive as an `isError` tool result.

## Wrap a real stdio MCP server (the drop-in mode)

The offline demo wraps the test server with a real `wrap` subprocess —
deny-before-server, redaction both directions, and an injected response
blocked on the way back:

```bash
PYTHONPATH=src python3 examples/stdio_wrap_fake_server.py
```

For your own client, swap the server command in `.mcp.json` /
`claude_desktop_config.json` for the firewall (full per-client snippets in
[examples/client-configs.md](../examples/client-configs.md)):

```json
{
  "mcpServers": {
    "github": {
      "command": "mcp-firewall",
      "args": ["wrap", "--policy", "./mcp-firewall.yaml", "--server", "github",
               "--", "npx", "-y", "@modelcontextprotocol/server-github"]
    }
  }
}
```

## Install from source

```bash
pip install -e .            # core — zero dependencies
pip install -e '.[yaml]'    # + YAML policy files (JSON needs nothing)
pip install -e '.[http]'    # + HTTP reverse proxy and /v1/decide
pip install -e '.[all]'     # everything
```

This puts `mcp-firewall` (and the short alias `mcpfw`) on your PATH. Until
then, `python3 -m mcp_firewall.cli` is the same CLI, and JSON policies work
with the zero-dependency core.

## Write a policy, validate it, try an attack

```bash
mcp-firewall init                              # writes mcp-firewall.yaml (balanced profile)
mcp-firewall check --policy mcp-firewall.yaml  # validate + show what's enabled
mcp-firewall simulate --direction response examples/messages/secret-leak.json
```

`simulate` prints the verdict JSON for one message and exits non-zero on a
denial — the shipped attack samples (`examples/messages/`) cover a secret
leak, a prompt injection, and an SSRF attempt. Start in `mode: monitor`
(logs what enforce *would* do, changes nothing), read
`mcp-firewall audit summary`, then switch to `enforce`.

## Where to next

- The four ways to put this in front of an agent: [deploy-modes.md](deploy-modes.md)
- What it catches and what it deliberately does not: [threat-model.md](threat-model.md)
- Every policy key: [policy-reference.md](policy-reference.md)
- Every capability claim, mapped to the file that implements it: [CLAIMS.md](CLAIMS.md)

# Wrapping MCP servers in popular clients

The stdio wrapper is a drop-in: replace the server command with `mcp-firewall wrap … -- <original command>`. Same policy file everywhere.

> If `mcp-firewall` isn't on the client's PATH, use the absolute path to the executable (e.g. `~/.venvs/agents/bin/mcp-firewall`) or `python -m mcp_firewall.cli`.

## Claude Code / any `.mcp.json` client

```json
{
  "mcpServers": {
    "github": {
      "command": "mcp-firewall",
      "args": ["wrap", "--policy", "./mcp-firewall.yaml", "--server", "github",
               "--", "npx", "-y", "@modelcontextprotocol/server-github"],
      "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "..." }
    }
  }
}
```

## Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "mcp-firewall",
      "args": ["wrap", "--policy", "/Users/me/policies/desktop.yaml",
               "--server", "filesystem", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "/Users/me/projects"]
    }
  }
}
```

Approvals: use `approvals: {provider: cli}` and grant/deny in the terminal that launched the app, or point `provider: webhook` at a Slack-bot endpoint — desktop apps have no tty.

## Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "browser": {
      "command": "mcp-firewall",
      "args": ["wrap", "--policy", "./mcp-firewall.yaml", "--server", "browser",
               "--", "npx", "-y", "@browsermcp/mcp"]
    }
  }
}
```

## Python (official `mcp` SDK, stdio transport)

Either wrap the spawned command:

```python
from mcp import StdioServerParameters

params = StdioServerParameters(
    command="mcp-firewall",
    args=["wrap", "--policy", "policy.yaml", "--server", "github",
          "--", "npx", "-y", "@modelcontextprotocol/server-github"],
)
```

…or skip the subprocess layer and guard the session in-process:

```python
from mcp_firewall import Firewall
from mcp_firewall.integrations import guard_client_session

fw = Firewall.from_file("policy.yaml")
guarded = guard_client_session(session, fw, server="github")
```

## Remote / HTTP MCP servers

Stdio wrapping doesn't apply — put the reverse proxy in front instead:

```bash
mcp-firewall serve --policy policy.yaml \
    --route linear=https://mcp.linear.app/mcp \
    --listen 127.0.0.1:8848
```

and point the client at `http://127.0.0.1:8848/mcp/linear`. Auth headers pass through untouched.

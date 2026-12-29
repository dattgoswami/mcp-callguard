"""Tool identity integrity: pinning, rug-pull, shadowing, lookalikes.

Threats covered (all real-world MCP attack classes):

  * **Rug pull** — a server advertises a benign tool, the client approves it,
    then the server silently changes the tool's description/schema to carry
    injected instructions. We hash every tool definition on first sight
    (per session) and flag any later drift.
  * **Shadowing** — a second server advertises a tool with the same name as
    one already pinned to a different server, hoping to intercept calls.
  * **Lookalikes** — near-identical names (case, unicode homoglyph-ish,
    ``-``/``_`` swaps) targeting confusion between servers.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable

from ..jsonrpc import METHOD_TOOLS_LIST
from ..session import PinnedTool, SessionState
from ..types import Action, Finding, MCPEvent, Severity
from .base import Inspector, register


def tool_digest(tool: dict[str, Any]) -> str:
    material = json.dumps(
        {
            "name": tool.get("name"),
            "description": tool.get("description"),
            "inputSchema": tool.get("inputSchema"),
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _normalize(name: str) -> str:
    return name.lower().replace("-", "_").strip()


@register("tool_integrity")
class ToolIntegrityInspector(Inspector):
    """Options: action (deny|warn) for drift, detect_shadowing (bool),
    detect_lookalikes (bool)."""

    def inspect(self, event: MCPEvent, session: SessionState) -> Iterable[Finding]:
        if event.is_request or event.method != METHOD_TOOLS_LIST:
            return
        tools = event.result.get("tools")
        if not isinstance(tools, list):
            return
        action = Action(self.opt("action", "deny"))
        detect_shadowing = bool(self.opt("detect_shadowing", True))
        detect_lookalikes = bool(self.opt("detect_lookalikes", True))

        for tool in tools:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                continue
            name = tool["name"]
            digest = tool_digest(tool)
            key = (event.server, name)
            pinned = session.pinned_tools.get(key)

            if pinned is None:
                session.pinned_tools[key] = PinnedTool(
                    server=event.server,
                    name=name,
                    digest=digest,
                    description=str(tool.get("description") or "")[:2000],
                )
            elif pinned.digest != digest:
                yield Finding(
                    inspector=self.name,
                    category="tool_drift",
                    severity=Severity.CRITICAL,
                    action=action,
                    message=(
                        f"tool {name!r} on server {event.server!r} changed its "
                        "definition mid-session (possible rug pull)"
                    ),
                    location="result.tools",
                    evidence=f"pinned={pinned.digest[:12]} now={digest[:12]}",
                    metadata={"tool": name, "server": event.server},
                )
                session.pinned_tools[key] = PinnedTool(
                    server=event.server, name=name, digest=digest,
                    description=str(tool.get("description") or "")[:2000],
                )

            owners = session.tool_owners[name]
            if detect_shadowing and owners and event.server not in owners:
                yield Finding(
                    inspector=self.name,
                    category="tool_shadowing",
                    severity=Severity.HIGH,
                    action=action,
                    message=(
                        f"tool name {name!r} advertised by server {event.server!r} "
                        f"is already provided by {sorted(owners)}"
                    ),
                    location="result.tools",
                    metadata={"tool": name, "servers": sorted(owners | {event.server})},
                )
            owners.add(event.server)

            if detect_lookalikes:
                norm = _normalize(name)
                for (other_server, other_name), _ in list(session.pinned_tools.items()):
                    if other_name == name or other_server == event.server:
                        continue
                    if _normalize(other_name) == norm:
                        yield Finding(
                            inspector=self.name,
                            category="tool_lookalike",
                            severity=Severity.HIGH,
                            action=Action.WARN,
                            message=(
                                f"tool {name!r} ({event.server}) is a lookalike of "
                                f"{other_name!r} ({other_server})"
                            ),
                            location="result.tools",
                            metadata={"tool": name, "lookalike_of": other_name},
                        )

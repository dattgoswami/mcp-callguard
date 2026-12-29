"""Protected-path guard for filesystem-shaped tool arguments.

Deliberately compatible with ferrum-gateway's ``PathGuard``
(crates/ferrum-gateway-mcp/src/path_guard.rs): the same well-known argument
keys and the same dependency-free glob dialect (``*``, ``**``, ``?``), so a
policy written for one layer behaves identically on the other when the two
run chained.

Like ferrum's, this is a *policy hint*, not a sandbox — it does not resolve
symlinks or ``..`` (the MCP server may run on another machine entirely).
"""

from __future__ import annotations

import re
from typing import Any, Iterable

from ..jsonrpc import METHOD_TOOLS_CALL
from ..session import SessionState
from ..types import Action, Finding, MCPEvent, Severity
from .base import Inspector, register
from .secrets import redact_for_log

# Same key set as ferrum-gateway's path guard.
PATH_KEYS = {"path", "file", "file_path", "filepath", "cwd", "workspace", "directory", "dir"}
PATH_LIST_KEYS = {"paths", "files"}

DEFAULT_PROTECTED = [
    ".env", ".env.*", "**/.env", "**/.env.*",
    "**/.git/**", "**/.ssh/**", "**/.aws/**", "**/.kube/**", "**/.gnupg/**",
    "**/id_rsa*", "**/id_ed25519*", "**/*.pem", "**/*.key",
    "**/*secret*", "**/credentials*",
]


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Ferrum-compatible glob: ``**`` crosses separators, ``*``/``?`` don't."""
    out: list[str] = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "*":
            if pattern[i : i + 3] == "**/":
                out.append(r"(?:[^/]+/)*")
                i += 3
                continue
            if pattern[i : i + 2] == "**":
                out.append(r".*")
                i += 2
                continue
            out.append(r"[^/]*")
        elif ch == "?":
            out.append(r"[^/]")
        else:
            out.append(re.escape(ch))
        i += 1
    return re.compile("^" + "".join(out) + "$")


def _iter_path_values(arguments: dict[str, Any]) -> Iterable[tuple[str, str]]:
    """Yield (dotted_location, path_value) for known path-shaped keys, recursively."""
    stack: list[tuple[str, Any]] = [("", arguments)]
    while stack:
        prefix, node = stack.pop()
        if isinstance(node, dict):
            for key, value in node.items():
                loc = f"{prefix}.{key}" if prefix else str(key)
                if key in PATH_KEYS and isinstance(value, str):
                    yield loc, value
                elif key in PATH_LIST_KEYS and isinstance(value, list):
                    for idx, item in enumerate(value):
                        if isinstance(item, str):
                            yield f"{loc}[{idx}]", item
                else:
                    stack.append((loc, value))
        elif isinstance(node, list):
            for idx, value in enumerate(node):
                stack.append((f"{prefix}[{idx}]", value))


@register("filesystem")
class FilesystemInspector(Inspector):
    """Options: protected_paths (globs), action (deny|require_approval|warn)."""

    def __init__(self, config: dict | None = None) -> None:
        super().__init__(config)
        self._protected = [
            (p, glob_to_regex(p)) for p in self.opt("protected_paths", DEFAULT_PROTECTED)
        ]

    def inspect(self, event: MCPEvent, session: SessionState) -> Iterable[Finding]:
        if not event.is_request or event.method != METHOD_TOOLS_CALL:
            return
        action = Action(self.opt("action", "deny"))
        for location, value in _iter_path_values(event.tool_arguments):
            normalized = value.replace("\\", "/").lstrip("./")
            for raw, pattern in self._protected:
                if pattern.match(normalized) or pattern.match(value):
                    yield Finding(
                        inspector=self.name,
                        category="protected_path",
                        severity=Severity.HIGH,
                        action=action,
                        message=f"tool argument touches protected path (pattern {raw!r})",
                        location=f"params.arguments.{location}",
                        evidence=redact_for_log(value, 200),
                        metadata={"pattern": raw, "path": redact_for_log(value, 500)},
                    )
                    break

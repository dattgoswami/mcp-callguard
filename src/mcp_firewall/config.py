"""Policy configuration: schema, loading, validation.

Policies are plain YAML (or JSON — zero dependencies) documents. The schema is
deliberately small and readable; everything has a safe default so
``mode: monitor`` with an empty policy is a valid starting point.

Tool patterns are shell-style globs (``fnmatch``): ``get_*``, ``github:delete_*``.
Prefix a pattern with ``re:`` to use a regular expression instead.
"""

from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .types import Action

__all__ = ["PolicyError", "Policy", "ServerPolicy", "ArgRule", "load_policy", "policy_from_dict", "compile_pattern"]


class PolicyError(ValueError):
    """Raised when a policy file is malformed, with a path to the bad key."""


def compile_pattern(pattern: str) -> re.Pattern[str]:
    """Compile a glob (default) or ``re:``-prefixed regex pattern."""
    if pattern.startswith("re:"):
        return re.compile(pattern[3:])
    return re.compile(fnmatch.translate(pattern))


def _match_any(patterns: list[re.Pattern[str]], value: str) -> bool:
    return any(p.match(value) for p in patterns)


@dataclass
class ArgRule:
    """Constraint on tool-call arguments.

    Example (YAML)::

        arg_rules:
          - tools: ["run_command", "execute"]
            arg: "command"
            deny_patterns: ["*rm -rf*", "*sudo *"]
            allow_patterns: ["git *", "ls*"]      # optional allowlist
            action: deny
    """

    tools: list[str]
    arg: str
    deny_patterns: list[str] = field(default_factory=list)
    allow_patterns: list[str] = field(default_factory=list)
    action: Action = Action.DENY
    _tools_re: list[re.Pattern[str]] = field(default_factory=list, repr=False)
    _deny_re: list[re.Pattern[str]] = field(default_factory=list, repr=False)
    _allow_re: list[re.Pattern[str]] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        self._tools_re = [compile_pattern(p) for p in self.tools]
        self._deny_re = [compile_pattern(p) for p in self.deny_patterns]
        self._allow_re = [compile_pattern(p) for p in self.allow_patterns]

    def applies_to(self, tool: str) -> bool:
        return _match_any(self._tools_re, tool)

    def violation(self, value: str) -> str | None:
        """Return a human-readable violation description, or None if OK."""
        for raw, pat in zip(self.deny_patterns, self._deny_re):
            if pat.match(value):
                return f"argument {self.arg!r} matches denied pattern {raw!r}"
        if self._allow_re and not _match_any(self._allow_re, value):
            return f"argument {self.arg!r} does not match any allowed pattern"
        return None


@dataclass
class ServerPolicy:
    """Tool-level policy for one logical MCP server."""

    name: str = "default"
    allow: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)
    approve: list[str] = field(default_factory=list)
    #: Fallback when a tool matches none of the lists; None inherits global.
    default_tool_action: Action | None = None
    arg_rules: list[ArgRule] = field(default_factory=list)
    #: Remove denied tools from tools/list responses so the model never sees
    #: them (less prompt bloat, less temptation).
    filter_tools: bool = True
    _allow_re: list[re.Pattern[str]] = field(default_factory=list, repr=False)
    _deny_re: list[re.Pattern[str]] = field(default_factory=list, repr=False)
    _approve_re: list[re.Pattern[str]] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        self._allow_re = [compile_pattern(p) for p in self.allow]
        self._deny_re = [compile_pattern(p) for p in self.deny]
        self._approve_re = [compile_pattern(p) for p in self.approve]

    def tool_action(self, tool: str, global_default: Action) -> Action:
        """Decision order mirrors ferrum-gateway: deny > approve > allow > default."""
        if _match_any(self._deny_re, tool):
            return Action.DENY
        if _match_any(self._approve_re, tool):
            return Action.REQUIRE_APPROVAL
        if _match_any(self._allow_re, tool):
            return Action.ALLOW
        return self.default_tool_action or global_default


@dataclass
class Policy:
    """Root policy object."""

    version: int = 1
    #: monitor = log findings, never block; enforce = act on findings.
    mode: str = "enforce"
    #: What happens to a tool that matches no allow/deny/approve pattern.
    default_tool_action: Action = Action.ALLOW
    servers: dict[str, ServerPolicy] = field(default_factory=dict)
    #: Raw per-inspector config dicts, keyed by inspector name. Each dict may
    #: contain ``enabled`` (bool) and inspector-specific options.
    inspectors: dict[str, dict[str, Any]] = field(default_factory=dict)
    limits: dict[str, Any] = field(default_factory=dict)
    approvals: dict[str, Any] = field(default_factory=dict)
    audit: dict[str, Any] = field(default_factory=dict)
    #: Where this policy was loaded from (enables hot reload); None if inline.
    source_path: Path | None = None

    @property
    def enforcing(self) -> bool:
        return self.mode == "enforce"

    def server(self, name: str) -> ServerPolicy:
        if name in self.servers:
            return self.servers[name]
        if "default" in self.servers:
            return self.servers["default"]
        return _EMPTY_SERVER

    def inspector_config(self, name: str) -> dict[str, Any]:
        return self.inspectors.get(name, {})

    def inspector_enabled(self, name: str, default: bool = True) -> bool:
        cfg = self.inspector_config(name)
        return bool(cfg.get("enabled", default))


_EMPTY_SERVER = ServerPolicy()


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise PolicyError(message)


def _parse_action(value: Any, where: str) -> Action:
    try:
        return Action(str(value))
    except ValueError:
        valid = ", ".join(a.value for a in Action)
        raise PolicyError(f"{where}: invalid action {value!r} (expected one of: {valid})") from None


def _parse_str_list(value: Any, where: str) -> list[str]:
    if value is None:
        return []
    _require(isinstance(value, list) and all(isinstance(v, str) for v in value),
             f"{where}: expected a list of strings, got {value!r}")
    return list(value)


def _parse_arg_rule(raw: Any, where: str) -> ArgRule:
    _require(isinstance(raw, dict), f"{where}: expected a mapping, got {raw!r}")
    _require("arg" in raw, f"{where}: missing required key 'arg'")
    known = {"tools", "arg", "deny_patterns", "allow_patterns", "action"}
    unknown = set(raw) - known
    _require(not unknown, f"{where}: unknown keys {sorted(unknown)} (known: {sorted(known)})")
    try:
        return ArgRule(
            tools=_parse_str_list(raw.get("tools", ["*"]), f"{where}.tools") or ["*"],
            arg=str(raw["arg"]),
            deny_patterns=_parse_str_list(raw.get("deny_patterns"), f"{where}.deny_patterns"),
            allow_patterns=_parse_str_list(raw.get("allow_patterns"), f"{where}.allow_patterns"),
            action=_parse_action(raw.get("action", "deny"), f"{where}.action"),
        )
    except re.error as exc:
        raise PolicyError(f"{where}: invalid pattern: {exc}") from exc


def _parse_server(name: str, raw: Any) -> ServerPolicy:
    where = f"servers.{name}"
    _require(isinstance(raw, dict), f"{where}: expected a mapping, got {raw!r}")
    tools = raw.get("tools", {})
    _require(isinstance(tools, dict), f"{where}.tools: expected a mapping")
    known = {"tools", "default_tool_action", "arg_rules", "filter_tools"}
    unknown = set(raw) - known
    _require(not unknown, f"{where}: unknown keys {sorted(unknown)} (known: {sorted(known)})")
    default_action = raw.get("default_tool_action")
    try:
        return ServerPolicy(
            name=name,
            allow=_parse_str_list(tools.get("allow"), f"{where}.tools.allow"),
            deny=_parse_str_list(tools.get("deny"), f"{where}.tools.deny"),
            approve=_parse_str_list(tools.get("approve"), f"{where}.tools.approve"),
            default_tool_action=_parse_action(default_action, f"{where}.default_tool_action")
            if default_action is not None
            else None,
            arg_rules=[
                _parse_arg_rule(rule, f"{where}.arg_rules[{i}]")
                for i, rule in enumerate(raw.get("arg_rules") or [])
            ],
            filter_tools=bool(raw.get("filter_tools", True)),
        )
    except re.error as exc:
        raise PolicyError(f"{where}: invalid pattern: {exc}") from exc


def policy_from_dict(raw: dict[str, Any], source_path: Path | None = None) -> Policy:
    _require(isinstance(raw, dict), f"policy root: expected a mapping, got {type(raw).__name__}")
    known = {"version", "mode", "default_tool_action", "servers", "inspectors",
             "limits", "approvals", "audit"}
    unknown = set(raw) - known
    _require(not unknown, f"policy root: unknown keys {sorted(unknown)} (known: {sorted(known)})")

    mode = str(raw.get("mode", "enforce"))
    _require(mode in ("enforce", "monitor"), f"mode: expected 'enforce' or 'monitor', got {mode!r}")

    servers_raw = raw.get("servers") or {}
    _require(isinstance(servers_raw, dict), "servers: expected a mapping of server name -> policy")

    inspectors_raw = raw.get("inspectors") or {}
    _require(isinstance(inspectors_raw, dict), "inspectors: expected a mapping")
    for name, cfg in inspectors_raw.items():
        _require(isinstance(cfg, dict), f"inspectors.{name}: expected a mapping, got {cfg!r}")

    return Policy(
        version=int(raw.get("version", 1)),
        mode=mode,
        default_tool_action=_parse_action(raw.get("default_tool_action", "allow"), "default_tool_action"),
        servers={name: _parse_server(name, cfg) for name, cfg in servers_raw.items()},
        inspectors={str(k): dict(v) for k, v in inspectors_raw.items()},
        limits=dict(raw.get("limits") or {}),
        approvals=dict(raw.get("approvals") or {}),
        audit=dict(raw.get("audit") or {}),
        source_path=source_path,
    )


def load_policy(path: str | Path) -> Policy:
    """Load a policy from a .yaml/.yml (needs pyyaml) or .json file."""
    path = Path(path).expanduser()
    if not path.exists():
        raise PolicyError(f"policy file not found: {path}")
    text = path.read_text(encoding="utf-8")
    if path.suffix in (".yaml", ".yml"):
        try:
            import yaml
        except ImportError as exc:
            raise PolicyError(
                "YAML policies need pyyaml: pip install pyyaml "
                "(or use a .json policy file)"
            ) from exc
        raw = yaml.safe_load(text) or {}
    elif path.suffix == ".json":
        raw = json.loads(text or "{}")
    else:
        raise PolicyError(f"unsupported policy format {path.suffix!r} (use .yaml, .yml, or .json)")
    return policy_from_dict(raw, source_path=path)

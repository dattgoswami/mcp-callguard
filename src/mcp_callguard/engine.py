"""The policy engine: turns an MCPEvent + Policy + inspector findings into a
Verdict.

Evaluation order for each event:

  1. tool policy   — deny > approve > allow > default (ferrum-compatible
                     ordering), plus per-server argument rules
  2. inspectors    — run in registration order; each inspector sees content
                     already transformed by earlier ones (so secret redaction
                     happens before anything else re-examines the text)
  3. tools/list filtering — denied tools are removed from listings so the
                     model never sees them (when server policy filter_tools)
  4. merge         — highest-ranked action wins; transformations downgrade
                     nothing (a redacted message can still be denied)

In ``mode: monitor`` findings are collected and audited but the verdict is
always ALLOW/WARN — the intended rollout path is monitor first, read the
audit log, then flip to enforce.
"""

from __future__ import annotations

import dataclasses
from typing import Any

from .config import Policy
from .inspectors import Inspector
from .inspectors.secrets import redact_for_log
from .jsonrpc import METHOD_TOOLS_CALL, METHOD_TOOLS_LIST, map_strings
from .session import SessionState
from .types import Action, Direction, Finding, MCPEvent, Severity, Verdict

# Methods that are always allowed through tool policy (protocol plumbing).
# Content inspectors still scan them.
SAFE_METHODS = {
    "initialize", "ping", "tools/list", "resources/list", "resources/templates/list",
    "prompts/list", "completion/complete", "logging/setLevel",
}


class Engine:
    def __init__(self, policy: Policy, inspectors: list[Inspector]) -> None:
        self.policy = policy
        self.inspectors = inspectors

    # ------------------------------------------------------------------
    def evaluate(self, event: MCPEvent, session: SessionState) -> Verdict:
        findings: list[Finding] = []
        working_event = event

        findings.extend(self._tool_policy_findings(event))

        for inspector in self.inspectors:
            try:
                inspector_findings = list(inspector.inspect(working_event, session))
            except Exception as exc:  # a broken inspector must not open the gate silently
                inspector_findings = [
                    Finding(
                        inspector=inspector.name,
                        category="inspector_error",
                        severity=Severity.HIGH,
                        action=Action.WARN,
                        message=f"inspector {inspector.name!r} crashed: {exc!r}",
                    )
                ]
            findings.extend(inspector_findings)
            working_event = self._apply_replacements(working_event, inspector_findings)

        if (
            event.direction is Direction.RESPONSE
            and event.method == METHOD_TOOLS_LIST
        ):
            working_event = self._filter_tools(working_event, findings)

        return self._merge(event, working_event, findings)

    # ------------------------------------------------------------------
    def _tool_policy_findings(self, event: MCPEvent) -> list[Finding]:
        if not event.is_request or event.method != METHOD_TOOLS_CALL or not event.tool:
            return []
        server_policy = self.policy.server(event.server)
        action = server_policy.tool_action(event.tool, self.policy.default_tool_action)
        findings: list[Finding] = []
        if action is not Action.ALLOW:
            findings.append(
                Finding(
                    inspector="policy",
                    category="tool_policy",
                    severity=Severity.MEDIUM if action is Action.REQUIRE_APPROVAL else Severity.HIGH,
                    action=action,
                    message=f"tool {event.tool!r} on server {event.server!r}: policy says {action.value}",
                    location="params.name",
                    metadata={"tool": event.tool, "server": event.server},
                )
            )

        for rule in server_policy.arg_rules:
            if not rule.applies_to(event.tool):
                continue
            value = event.tool_arguments.get(rule.arg)
            if value is None:
                continue
            violation = rule.violation(str(value))
            if violation:
                findings.append(
                    Finding(
                        inspector="policy",
                        category="arg_rule",
                        severity=Severity.HIGH,
                        action=rule.action,
                        message=f"tool {event.tool!r}: {violation}",
                        location=f"params.arguments.{rule.arg}",
                        evidence=redact_for_log(str(value), 200),
                    )
                )
        return findings

    # ------------------------------------------------------------------
    @staticmethod
    def _apply_replacements(event: MCPEvent, findings: list[Finding]) -> MCPEvent:
        replacements = {
            f.location: f.metadata["replacement"]
            for f in findings
            if f.location and "replacement" in f.metadata
        }
        if not replacements:
            return event
        transformed = map_strings(event.message, lambda path, s: replacements.get(path, s))
        return dataclasses.replace(event, message=transformed)

    # ------------------------------------------------------------------
    def _filter_tools(self, event: MCPEvent, findings: list[Finding]) -> MCPEvent:
        server_policy = self.policy.server(event.server)
        if not server_policy.filter_tools:
            return event
        result = event.message.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            return event
        kept: list[Any] = []
        hidden: list[str] = []
        for tool in result["tools"]:
            name = tool.get("name") if isinstance(tool, dict) else None
            if isinstance(name, str):
                action = server_policy.tool_action(name, self.policy.default_tool_action)
                if action is Action.DENY:
                    hidden.append(name)
                    continue
            kept.append(tool)
        if not hidden:
            return event
        findings.append(
            Finding(
                inspector="policy",
                category="tools_filtered",
                severity=Severity.INFO,
                action=Action.REDACT,
                message=f"hid {len(hidden)} denied tool(s) from listing: {', '.join(hidden[:10])}",
                location="result.tools",
                metadata={"hidden": hidden},
            )
        )
        message = dict(event.message)
        message["result"] = {**result, "tools": kept}
        return dataclasses.replace(event, message=message)

    # ------------------------------------------------------------------
    def _merge(self, original: MCPEvent, working: MCPEvent, findings: list[Finding]) -> Verdict:
        transformed = working.message if working.message is not original.message else None

        if not findings and transformed is None:
            return Verdict(action=Action.ALLOW)

        if not self.policy.enforcing:
            # monitor mode: observe only — no blocking, no redaction. Record
            # what WOULD have happened so the audit log shows enforcement
            # impact before anyone flips the switch.
            for f in findings:
                f.metadata.setdefault("monitor_would", f.action.value)
            return Verdict(
                action=Action.WARN if findings else Action.ALLOW,
                findings=findings,
            )

        top = max((f.action.rank for f in findings), default=Action.ALLOW.rank)
        action = next(a for a in Action if a.rank == top)

        if action.rank <= Action.REDACT.rank and transformed is not None:
            action = Action.REDACT

        reason = None
        blocking = [f for f in findings if f.action.rank >= Action.REQUIRE_APPROVAL.rank]
        if blocking and self.policy.enforcing:
            reason = "; ".join(dict.fromkeys(f.message for f in blocking[:3]))

        return Verdict(
            action=action,
            findings=findings,
            # kept through REQUIRE_APPROVAL so an approved message still goes
            # out with its redactions applied; DENY forwards nothing
            transformed_message=transformed if action.rank <= Action.REQUIRE_APPROVAL.rank else None,
            reason=reason,
        )

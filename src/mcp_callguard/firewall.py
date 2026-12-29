"""The Firewall facade — the one object integrations talk to.

    from mcp_callguard import Firewall

    fw = Firewall.from_file("policy.yaml")
    verdict = fw.check(message, direction="request", server="github",
                       session_id="run-42")
    if verdict.allowed:
        forward(verdict.transformed_message or message)

``check()`` is synchronous and never blocks on approvals (REQUIRE_APPROVAL
comes back as-is). ``decide()`` is the async variant that also resolves
approvals through the configured provider.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from .approvals import ApprovalManager, ApprovalRequest, create_approval_provider
from .audit import AuditLog
from .config import Policy, load_policy, policy_from_dict
from .engine import Engine
from .inspectors import create_inspectors
from .session import SessionState, SessionStore
from .types import Action, Direction, MCPEvent, Verdict

__all__ = ["Firewall"]


class Firewall:
    def __init__(
        self,
        policy: Policy | dict[str, Any] | None = None,
        *,
        hot_reload: bool = True,
    ) -> None:
        if policy is None:
            policy = Policy()  # permissive defaults + built-in inspectors
        elif isinstance(policy, dict):
            policy = policy_from_dict(policy)
        self.policy = policy
        self._hot_reload = hot_reload and policy.source_path is not None
        self._policy_mtime = self._mtime()
        self.sessions = SessionStore()
        self.audit = AuditLog(policy.audit)
        self.engine = Engine(policy, create_inspectors(policy.inspectors))
        self.approvals = ApprovalManager(
            create_approval_provider(policy.approvals),
            remember_seconds=float(policy.approvals.get("remember_seconds", 300)),
        )

    # -- construction ----------------------------------------------------
    @classmethod
    def from_file(cls, path: str | Path, *, hot_reload: bool = True) -> "Firewall":
        return cls(load_policy(path), hot_reload=hot_reload)

    # -- hot reload --------------------------------------------------------
    def _mtime(self) -> float | None:
        if self.policy.source_path is None:
            return None
        try:
            return self.policy.source_path.stat().st_mtime
        except OSError:
            return None

    def reload_if_changed(self) -> bool:
        """Re-read the policy file if its mtime moved. Returns True on reload.

        A policy that fails to parse keeps the previous one active (fail
        closed would kill live sessions on a syntax typo; the error goes to
        stderr and the old rules keep enforcing).
        """
        if not self._hot_reload:
            return False
        mtime = self._mtime()
        if mtime is None or mtime == self._policy_mtime:
            return False
        self._policy_mtime = mtime
        assert self.policy.source_path is not None
        try:
            new_policy = load_policy(self.policy.source_path)
            new_engine = Engine(new_policy, create_inspectors(new_policy.inspectors))
        except Exception as exc:
            print(f"mcp-callguard: policy reload failed, keeping previous policy: {exc}", file=sys.stderr)
            return False
        self.policy = new_policy
        self.engine = new_engine
        return True

    # -- evaluation --------------------------------------------------------
    def make_event(
        self,
        message: dict[str, Any],
        *,
        direction: Direction | str,
        server: str = "default",
        session_id: str = "default",
        method: str | None = None,
        tool: str | None = None,
    ) -> MCPEvent:
        from . import jsonrpc

        if isinstance(direction, str):
            direction = Direction(direction)
        if method is None:
            method = jsonrpc.method_of(message)
        if tool is None and method == jsonrpc.METHOD_TOOLS_CALL:
            tool = jsonrpc.tool_name_of(message)
        return MCPEvent(
            direction=direction,
            message=message,
            server=server,
            session_id=session_id,
            method=method,
            tool=tool,
        )

    def session(self, session_id: str) -> SessionState:
        return self.sessions.get(session_id)

    def evaluate(self, event: MCPEvent, *, record: bool = True) -> Verdict:
        self.reload_if_changed()
        verdict = self.engine.evaluate(event, self.sessions.get(event.session_id))
        if record:
            self.audit.record(event, verdict)
        return verdict

    def check(
        self,
        message: dict[str, Any],
        *,
        direction: Direction | str,
        server: str = "default",
        session_id: str = "default",
        method: str | None = None,
        tool: str | None = None,
    ) -> Verdict:
        """Synchronous evaluation. REQUIRE_APPROVAL is returned unresolved."""
        event = self.make_event(
            message, direction=direction, server=server,
            session_id=session_id, method=method, tool=tool,
        )
        return self.evaluate(event)

    async def decide(
        self,
        message: dict[str, Any],
        *,
        direction: Direction | str,
        server: str = "default",
        session_id: str = "default",
        method: str | None = None,
        tool: str | None = None,
    ) -> Verdict:
        """Async evaluation that resolves approvals to a final allow/deny."""
        event = self.make_event(
            message, direction=direction, server=server,
            session_id=session_id, method=method, tool=tool,
        )
        verdict = self.evaluate(event, record=False)
        verdict = await self.resolve_approval(event, verdict)
        self.audit.record(event, verdict)
        return verdict

    async def resolve_approval(self, event: MCPEvent, verdict: Verdict) -> Verdict:
        if verdict.action is not Action.REQUIRE_APPROVAL:
            return verdict
        blocking = [f for f in verdict.findings if f.action is Action.REQUIRE_APPROVAL]
        request = ApprovalRequest.from_event(
            event, verdict.reason or "policy requires approval", blocking
        )
        decision = await self.approvals.resolve(request)
        if decision.approved:
            return Verdict(
                action=Action.REDACT if verdict.transformed_message is not None else Action.ALLOW,
                findings=verdict.findings,
                transformed_message=verdict.transformed_message,
                reason=f"approved ({decision.note})" if decision.note else "approved",
            )
        note = f": {decision.note}" if decision.note else ""
        return Verdict(
            action=Action.DENY,
            findings=verdict.findings,
            reason=f"approval denied{note} — {verdict.reason or 'policy requires approval'}",
        )

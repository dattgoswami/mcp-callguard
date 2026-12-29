"""Human-in-the-loop approvals.

When a verdict is REQUIRE_APPROVAL the proxy parks the message and asks an
ApprovalProvider. Providers are async; timeouts fall back to the configured
default (deny, per fail-closed principle). Grants can be remembered per
(session, server, tool) for a TTL so one approval doesn't become forty
prompts in an agent loop.

Built-ins:
  * ``auto``    — always approve or always deny (testing, monitor rollouts)
  * ``cli``     — prompt on the controlling terminal (/dev/tty, works even in
                  stdio-wrapper mode where stdin/stdout carry the protocol)
  * ``webhook`` — POST the request to an HTTP endpoint that replies
                  ``{"approved": true|false}`` (Slack bots, dashboards, ...)
"""

from __future__ import annotations

import asyncio
import json
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from ..types import Finding, MCPEvent


@dataclass
class ApprovalRequest:
    request_id: str
    session_id: str
    server: str
    tool: str | None
    method: str | None
    reason: str
    findings: list[Finding] = field(default_factory=list)
    #: Truncated preview of tool arguments — enough for a human to judge.
    arguments_preview: str = ""

    @classmethod
    def from_event(cls, event: MCPEvent, reason: str, findings: list[Finding]) -> "ApprovalRequest":
        preview = json.dumps(event.tool_arguments, ensure_ascii=False, default=str)
        if len(preview) > 800:
            preview = preview[:800] + "…"
        return cls(
            request_id=event.event_id,
            session_id=event.session_id,
            server=event.server,
            tool=event.tool,
            method=event.method,
            reason=reason,
            findings=findings,
            arguments_preview=preview,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "session_id": self.session_id,
            "server": self.server,
            "tool": self.tool,
            "method": self.method,
            "reason": self.reason,
            "findings": [f.to_dict() for f in self.findings],
            "arguments_preview": self.arguments_preview,
        }


@dataclass
class ApprovalDecision:
    approved: bool
    #: Cache this decision for the (session, server, tool) key.
    remember: bool = False
    note: str = ""


class ApprovalProvider:
    async def request(self, req: ApprovalRequest) -> ApprovalDecision:
        raise NotImplementedError


class AutoProvider(ApprovalProvider):
    def __init__(self, approve: bool) -> None:
        self._approve = approve

    async def request(self, req: ApprovalRequest) -> ApprovalDecision:
        return ApprovalDecision(approved=self._approve, note="auto")


class CliProvider(ApprovalProvider):
    """Interactive y/n prompt on /dev/tty (never the protocol streams)."""

    def __init__(self, timeout_seconds: float = 120.0) -> None:
        self._timeout = timeout_seconds

    def _ask(self, req: ApprovalRequest) -> ApprovalDecision:
        try:
            tty_out = open("/dev/tty", "w")
            tty_in = open("/dev/tty", "r")
        except OSError:
            return ApprovalDecision(approved=False, note="no tty available; denied")
        with tty_out, tty_in:
            tty_out.write(
                f"\n┌─ MCP Firewall approval ──────────────────────────\n"
                f"│ session: {req.session_id}   server: {req.server}\n"
                f"│ tool:    {req.tool or req.method}\n"
                f"│ reason:  {req.reason}\n"
                f"│ args:    {req.arguments_preview[:300]}\n"
                f"└─ approve? [y]es / [n]o / [a]lways for this session: "
            )
            tty_out.flush()
            answer = tty_in.readline().strip().lower()
        if answer in ("y", "yes"):
            return ApprovalDecision(approved=True)
        if answer in ("a", "always"):
            return ApprovalDecision(approved=True, remember=True)
        return ApprovalDecision(approved=False)

    async def request(self, req: ApprovalRequest) -> ApprovalDecision:
        loop = asyncio.get_running_loop()
        try:
            return await asyncio.wait_for(
                loop.run_in_executor(None, self._ask, req), timeout=self._timeout
            )
        except asyncio.TimeoutError:
            return ApprovalDecision(approved=False, note=f"approval timed out after {self._timeout}s")


class WebhookProvider(ApprovalProvider):
    """POSTs the approval request; expects {"approved": bool, "remember": bool?}."""

    def __init__(self, url: str, timeout_seconds: float = 120.0, headers: dict[str, str] | None = None) -> None:
        self._url = url
        self._timeout = timeout_seconds
        self._headers = headers or {}

    def _post(self, req: ApprovalRequest) -> ApprovalDecision:
        body = json.dumps(req.to_dict()).encode("utf-8")
        http_req = urllib.request.Request(
            self._url,
            data=body,
            headers={"Content-Type": "application/json", **self._headers},
            method="POST",
        )
        try:
            with urllib.request.urlopen(http_req, timeout=self._timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            return ApprovalDecision(approved=False, note=f"webhook error: {exc}")
        return ApprovalDecision(
            approved=bool(payload.get("approved", False)),
            remember=bool(payload.get("remember", False)),
            note=str(payload.get("note", "")),
        )

    async def request(self, req: ApprovalRequest) -> ApprovalDecision:
        loop = asyncio.get_running_loop()
        try:
            return await asyncio.wait_for(
                loop.run_in_executor(None, self._post, req), timeout=self._timeout + 5
            )
        except asyncio.TimeoutError:
            return ApprovalDecision(approved=False, note="webhook timed out")


def create_approval_provider(config: dict[str, Any]) -> ApprovalProvider:
    kind = str(config.get("provider", "auto"))
    timeout = float(config.get("timeout_seconds", 120))
    if kind == "auto":
        return AutoProvider(approve=bool(config.get("approve", False)))
    if kind == "cli":
        return CliProvider(timeout_seconds=timeout)
    if kind == "webhook":
        url = config.get("webhook_url")
        if not url:
            raise ValueError("approvals.provider=webhook requires approvals.webhook_url")
        return WebhookProvider(url=str(url), timeout_seconds=timeout,
                               headers=dict(config.get("webhook_headers") or {}))
    raise ValueError(f"unknown approvals.provider {kind!r} (auto|cli|webhook)")


class ApprovalManager:
    """Wraps a provider with a TTL grant cache."""

    def __init__(self, provider: ApprovalProvider, remember_seconds: float = 300.0) -> None:
        self.provider = provider
        self._remember = remember_seconds
        self._grants: dict[tuple[str, str, str], float] = {}

    def _key(self, req: ApprovalRequest) -> tuple[str, str, str]:
        return (req.session_id, req.server, req.tool or req.method or "?")

    async def resolve(self, req: ApprovalRequest) -> ApprovalDecision:
        key = self._key(req)
        expiry = self._grants.get(key)
        if expiry is not None:
            if expiry > time.time():
                return ApprovalDecision(approved=True, note="cached grant")
            del self._grants[key]
        decision = await self.provider.request(req)
        if decision.approved and decision.remember:
            self._grants[key] = time.time() + self._remember
        return decision

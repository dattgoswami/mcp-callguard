"""Taint gate: the "lethal trifecta" mitigation.

An agent with (1) access to untrusted content, (2) access to private data or
dangerous capabilities, and (3) an exfiltration channel can be fully
compromised by a single successful injection. Heuristic scanners will miss
novel injections, so this inspector enforces a *structural* rule instead:

  once untrusted content has entered the session (the session is *tainted*),
  calls to dangerous tools require approval (or are denied).

Tainting happens two ways:
  * the prompt_injection inspector saw a high-severity signal, or
  * a tool matching ``untrusted_tools`` patterns returned content (web fetch,
    browser, search, email readers — anything ingesting attacker-reachable
    text), when ``taint_on_untrusted_tools`` is on.
"""

from __future__ import annotations

from typing import Iterable

from ..config import compile_pattern
from ..session import SessionState
from ..types import Action, Finding, MCPEvent, Severity
from .base import Inspector, register

DEFAULT_RESTRICTED = [
    "*exec*", "*shell*", "*command*", "*terminal*",
    "*delete*", "*remove*", "*drop*",
    "*send*", "*email*", "*message*", "*post*", "*tweet*",
    "*transfer*", "*payment*", "*pay*", "*withdraw*",
    "*write*", "*create_pull*", "*push*", "*deploy*",
]

DEFAULT_UNTRUSTED = [
    "*fetch*", "*browse*", "*navigate*", "*web*", "*search*",
    "*scrape*", "*crawl*", "*read_url*", "*http*", "*download*",
]


@register("taint")
class TaintInspector(Inspector):
    """Options: action (require_approval|deny|warn), restricted_tools (globs),
    untrusted_tools (globs), taint_on_untrusted_tools (bool, default True)."""

    def __init__(self, config: dict | None = None) -> None:
        super().__init__(config)
        self._restricted = [compile_pattern(p) for p in self.opt("restricted_tools", DEFAULT_RESTRICTED)]
        self._untrusted = [compile_pattern(p) for p in self.opt("untrusted_tools", DEFAULT_UNTRUSTED)]

    def inspect(self, event: MCPEvent, session: SessionState) -> Iterable[Finding]:
        tool = event.tool
        if not tool:
            return

        # Responses from untrusted-surface tools taint the session.
        if (
            not event.is_request
            and bool(self.opt("taint_on_untrusted_tools", True))
            and any(p.match(tool) for p in self._untrusted)
        ):
            if not session.tainted:
                session.taint(f"content ingested from untrusted-surface tool {tool!r}")
            return

        # Requests to restricted tools are gated once tainted.
        if event.is_request and session.tainted and any(p.match(tool) for p in self._restricted):
            action = Action(self.opt("action", "require_approval"))
            reasons = "; ".join(session.taint_reasons[:3])
            yield Finding(
                inspector=self.name,
                category="tainted_session",
                severity=Severity.HIGH,
                action=action,
                message=(
                    f"call to sensitive tool {tool!r} after untrusted content "
                    f"entered the session ({reasons})"
                ),
                location="params.name",
                metadata={"taint_reasons": session.taint_reasons},
            )

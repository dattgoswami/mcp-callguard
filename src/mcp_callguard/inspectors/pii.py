"""PII detection and redaction (emails, SSNs, credit cards, phones, IPs).

Defaults are conservative: only entity types with low false-positive rates
are on (email, ssn, credit_card). Phones and IPs are opt-in because they
collide with ordinary numeric/technical content in developer tooling.
"""

from __future__ import annotations

import re
from typing import Iterable

from ..session import SessionState
from ..types import Action, Finding, MCPEvent, Severity
from .base import Inspector, register

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_CREDIT_CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_PHONE = re.compile(r"(?<![\d.])(?:\+?1[ .-]?)?\(?\d{3}\)?[ .-]?\d{3}[ .-]?\d{4}(?![\d.])")
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")

_SKIP_PATHS = ("jsonrpc", "id", "method")


def luhn_ok(digits: str) -> bool:
    digits = re.sub(r"[ -]", "", digits)
    if not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


@register("pii")
class PIIInspector(Inspector):
    """Options: action (redact|deny|warn), entities (list of
    email|ssn|credit_card|phone|ipv4), directions (list)."""

    default_enabled = True

    def inspect(self, event: MCPEvent, session: SessionState) -> Iterable[Finding]:
        directions = self.opt("directions", ["request", "response"])
        if event.direction.value not in directions:
            return
        action = Action(self.opt("action", "redact"))
        entities = set(self.opt("entities", ["email", "ssn", "credit_card"]))

        from ..jsonrpc import iter_strings

        for path, text in iter_strings(event.message):
            if path.split(".")[0] in _SKIP_PATHS or not text:
                continue
            found: dict[str, int] = {}
            redacted = text

            def _count(kind: str, replacement: str):
                def sub(m: re.Match[str]) -> str:
                    found[kind] = found.get(kind, 0) + 1
                    return replacement

                return sub

            if "email" in entities:
                redacted = _EMAIL.sub(_count("email", "[REDACTED:email]"), redacted)
            if "ssn" in entities:
                redacted = _SSN.sub(_count("ssn", "[REDACTED:ssn]"), redacted)
            if "credit_card" in entities:
                def _cc(m: re.Match[str]) -> str:
                    if luhn_ok(m.group(0)):
                        found["credit_card"] = found.get("credit_card", 0) + 1
                        return "[REDACTED:credit_card]"
                    return m.group(0)

                redacted = _CREDIT_CARD.sub(_cc, redacted)
            if "phone" in entities:
                redacted = _PHONE.sub(_count("phone", "[REDACTED:phone]"), redacted)
            if "ipv4" in entities:
                redacted = _IPV4.sub(_count("ipv4", "[REDACTED:ipv4]"), redacted)

            if not found:
                continue
            summary = ", ".join(f"{k}×{n}" for k, n in sorted(found.items()))
            yield Finding(
                inspector=self.name,
                category="pii",
                severity=Severity.MEDIUM,
                action=action,
                message=f"PII detected ({summary})",
                location=path,
                evidence=summary,
                metadata={"replacement": redacted, "entities": found},
            )

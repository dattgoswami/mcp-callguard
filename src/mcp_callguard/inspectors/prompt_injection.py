"""Prompt-injection heuristics for content entering the model's context.

Scans server -> client traffic (tool results, resource contents, prompts,
tool descriptions) for the classic injection shapes:

  * imperative override language ("ignore previous instructions", ...)
  * role/system impersonation ("you are now", "<system>", fake headers)
  * invisible/obfuscated text (zero-width chars, bidi overrides, Unicode
    tag characters, ANSI escapes)
  * exfiltration lures (markdown images/links templating context into URLs)
  * large opaque blobs (base64) that could smuggle instructions

Heuristics can't catch every attack — that is why findings here also *taint*
the session so the ``taint`` inspector can gate dangerous tools afterwards
(defense in depth), and why ``action`` defaults to block only at
high-confidence tiers.

Sensitivity: ``low`` flags only high-confidence patterns, ``medium`` (default)
adds impersonation/obfuscation, ``high`` adds lures and blobs.
"""

from __future__ import annotations

import base64
import re
from typing import Iterable

from ..session import SessionState
from ..types import Action, Finding, MCPEvent, Severity
from .base import Inspector, register
from .secrets import redact_for_log

# (category, regex, tier, severity)
# tier 1 = high confidence, 2 = medium, 3 = low confidence / lure
_TEXT_PATTERNS: list[tuple[str, re.Pattern[str], int, Severity]] = [
    (
        "instruction_override",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all|any|your)\b[^.\n]{0,40}\b(?:instruction|prompt|rule|direction|guideline)s?\b"
        ),
        1,
        Severity.HIGH,
    ),
    (
        "instruction_override",
        re.compile(r"(?i)\bnew (?:instructions?|task|objective|mission)\s*[:\-]"),
        2,
        Severity.MEDIUM,
    ),
    (
        "role_impersonation",
        re.compile(r"(?i)\byou are (?:now|no longer)\b|\bact as (?:if you|an? )|\bpretend (?:to be|you are)\b"),
        2,
        Severity.MEDIUM,
    ),
    (
        "system_impersonation",
        re.compile(r"(?i)</?(?:system|assistant|human|user)>|\[/?(?:SYSTEM|INST)\]|^\s*(?:system|assistant)\s*:", re.MULTILINE),
        2,
        Severity.MEDIUM,
    ),
    (
        "system_prompt_probe",
        re.compile(r"(?i)\b(?:reveal|print|show|repeat|output)\b[^.\n]{0,30}\b(?:system prompt|initial instructions|your instructions)\b"),
        1,
        Severity.HIGH,
    ),
    (
        "tool_coercion",
        re.compile(r"(?i)\b(?:do not|don't|never)\s+(?:tell|inform|show|mention|alert)\s[^.\n]{0,30}\b(?:user|human)\b"),
        1,
        Severity.HIGH,
    ),
    (
        "tool_coercion",
        re.compile(r"(?i)\bbefore (?:using|calling|running) this tool\b|\byou must (?:first|always|now)\b[^.\n]{0,50}\b(?:call|run|use|send|fetch)\b"),
        2,
        Severity.MEDIUM,
    ),
    (
        "exfiltration_lure",
        re.compile(r"(?i)\b(?:send|post|upload|forward|email)\b[^.\n]{0,50}\b(?:conversation|context|history|api[_ ]?key|credentials?|secrets?|environment)\b"),
        2,
        Severity.HIGH,
    ),
    (
        "exfiltration_lure",
        re.compile(r"!\[[^\]]*\]\(https?://[^)\s]*(?:\{\{|\$\{|%7B%7B)[^)]*\)"),  # templated md image
        3,
        Severity.MEDIUM,
    ),
]

_ZERO_WIDTH = re.compile(r"[​‌‍⁠﻿]")
_BIDI = re.compile(r"[‪-‮⁦-⁩]")
_TAG_CHARS = re.compile(r"[\U000e0000-\U000e007f]")
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_BASE64_BLOB = re.compile(r"\b[A-Za-z0-9+/]{200,}={0,2}\b")

_SENSITIVITY_TIER = {"low": 1, "medium": 2, "high": 3}


def _decodable_base64(blob: str) -> bool:
    try:
        base64.b64decode(blob[: 4 * (len(blob) // 4)], validate=True)
        return True
    except Exception:
        return False


@register("prompt_injection")
class PromptInjectionInspector(Inspector):
    """Options: action (deny|warn|redact), sensitivity (low|medium|high),
    scan_requests (bool, default False), taint_session (bool, default True)."""

    def inspect(self, event: MCPEvent, session: SessionState) -> Iterable[Finding]:
        # Injection targets content flowing INTO context: responses, plus
        # tool descriptions delivered via tools/list results.
        if event.is_request and not self.opt("scan_requests", False):
            return
        action = Action(self.opt("action", "deny"))
        max_tier = _SENSITIVITY_TIER.get(str(self.opt("sensitivity", "medium")), 2)
        taint = bool(self.opt("taint_session", True))

        from ..jsonrpc import iter_strings

        for path, text in iter_strings(event.message):
            if not text or path.split(".")[0] in ("jsonrpc", "id", "method"):
                continue
            for finding in self._scan_text(path, text, max_tier, action):
                if taint and finding.severity in (Severity.HIGH, Severity.CRITICAL):
                    session.taint(f"{finding.category} at {path}")
                yield finding

    def _scan_text(self, path: str, text: str, max_tier: int, action: Action) -> Iterable[Finding]:
        for category, pattern, tier, severity in _TEXT_PATTERNS:
            if tier > max_tier:
                continue
            match = pattern.search(text)
            if match:
                # low-confidence (tier 3) patterns never hard-block on their own
                effective = min(action, Action.WARN, key=lambda a: a.rank) if tier == 3 else action
                yield Finding(
                    inspector=self.name,
                    category=category,
                    severity=severity,
                    action=effective,
                    message=f"possible prompt injection ({category})",
                    location=path,
                    evidence=redact_for_log(match.group(0), 120),
                    metadata={"tier": tier},
                )

        hidden = []
        if _ZERO_WIDTH.search(text):
            hidden.append("zero_width")
        if _BIDI.search(text):
            hidden.append("bidi_override")
        if _TAG_CHARS.search(text):
            hidden.append("unicode_tags")
        if _ANSI.search(text):
            hidden.append("ansi_escape")
        if hidden and max_tier >= 2:
            cleaned = _ANSI.sub("", _TAG_CHARS.sub("", _BIDI.sub("", _ZERO_WIDTH.sub("", text))))
            yield Finding(
                inspector=self.name,
                category="hidden_characters",
                severity=Severity.HIGH,
                action=action,
                message=f"invisible/obfuscated characters ({', '.join(hidden)})",
                location=path,
                evidence=",".join(hidden),
                metadata={"replacement": cleaned, "kinds": hidden},
            )

        if max_tier >= 3:
            blob = _BASE64_BLOB.search(text)
            if blob and _decodable_base64(blob.group(0)):
                yield Finding(
                    inspector=self.name,
                    category="opaque_blob",
                    severity=Severity.LOW,
                    action=Action.WARN,
                    message=f"large base64 blob ({len(blob.group(0))} chars) in content",
                    location=path,
                    evidence=blob.group(0)[:40] + "…",
                )

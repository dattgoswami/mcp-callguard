"""Secret detection and redaction.

Catches credentials moving in either direction:
  * request: the agent exfiltrating a key it saw in context to an MCP tool
  * response: an MCP server leaking credentials (env dumps, config reads)
    into the model's context

Detection is pattern-first (well-known token shapes), with an optional
entropy check for generic assigned secrets (``api_key = "..."``).
"""

from __future__ import annotations

import math
import re
from typing import Iterable

from ..session import SessionState
from ..types import Action, Finding, MCPEvent, Severity
from .base import Inspector, register

# The whole key, not just its header line. Three cases, in order:
#   1. header ... footer: redact all of it, whatever is in between (escaped
#      newlines, line numbers, encryption headers).
#   2. no footer (truncated output) but key material follows: redact the rest
#      of the text, since there is no telling where the key stops.
#   3. header only, e.g. prose about PEM files: redact just the header.
# Neither 1 nor 2 scans past the next header, which keeps matching linear on
# hostile input full of headers.
_PRIVATE_KEY = re.compile(
    r"""(?xs)
    -----BEGIN\ [A-Z ]*PRIVATE\ KEY(?:\ BLOCK)?-----
    (?:
        (?:(?!-----BEGIN\ ).)*? -----END\ [A-Z ]*PRIVATE\ KEY(?:\ BLOCK)?-----
      | (?=.{0,200}?[A-Za-z0-9+/]{32}) (?:(?!-----BEGIN\ ).)*
    )?
    """
)

# (name, regex, severity). Shapes chosen for near-zero false positives.
_PATTERNS: list[tuple[str, re.Pattern[str], Severity]] = [
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), Severity.CRITICAL),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b"), Severity.CRITICAL),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b"), Severity.CRITICAL),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9\-_]{20,}\b"), Severity.CRITICAL),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), Severity.CRITICAL),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b"), Severity.CRITICAL),
    ("openai_key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9\-_]{20,}\b"), Severity.CRITICAL),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), Severity.CRITICAL),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}\b"), Severity.CRITICAL),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), Severity.CRITICAL),
    ("pypi_token", re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{20,}\b"), Severity.CRITICAL),
    ("huggingface_token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"), Severity.CRITICAL),
    ("private_key_block", _PRIVATE_KEY, Severity.CRITICAL),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b"), Severity.HIGH),
    ("bearer_header", re.compile(r"(?i)\bauthorization\s*[:=]\s*[\"']?bearer\s+[A-Za-z0-9\-._~+/]{16,}={0,2}", ), Severity.HIGH),
    ("connection_string", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:@/]+:[^\s@/]+@[^\s/]+", re.IGNORECASE), Severity.CRITICAL),
]

# generic `secret = "value"` assignments, gated by an entropy check
_ASSIGNED_SECRET = re.compile(
    r"""(?ix)
    \b(?P<key>[A-Za-z0-9_\-]*(?:secret|passwd|password|api[_-]?key|access[_-]?key|auth[_-]?token|private[_-]?key)[A-Za-z0-9_\-]*)
    \s*[:=]\s*
    ["']?(?P<value>[A-Za-z0-9+/\-_.=]{12,128})["']?
    """
)

DEFAULT_ENTROPY_THRESHOLD = 3.8

_SKIP_PATHS = ("jsonrpc", "id", "method")


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    total = len(value)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def mask(value: str) -> str:
    """Keep just enough of the token to identify it in logs."""
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}…{value[-2:]}"


def redact_secrets(
    text: str, entropy_threshold: float | None = DEFAULT_ENTROPY_THRESHOLD
) -> tuple[str, list[tuple[str, str]], Severity]:
    """Replace recognized secrets with ``[REDACTED:kind]``.

    Returns (redacted text, [(kind, matched secret)], severity). An
    ``entropy_threshold`` of None skips the generic assigned-secret check.
    """
    hits: list[tuple[str, str]] = []
    severity = Severity.HIGH
    redacted = text
    for kind, pattern, sev in _PATTERNS:
        def _sub(m: re.Match[str], _kind: str = kind) -> str:
            hits.append((_kind, m.group(0)))
            return f"[REDACTED:{_kind}]"

        redacted = pattern.sub(_sub, redacted)
        if hits and sev.value == Severity.CRITICAL.value:
            severity = Severity.CRITICAL

    if entropy_threshold is not None:
        def _sub_assigned(m: re.Match[str]) -> str:
            value = m.group("value")
            if shannon_entropy(value) < entropy_threshold:
                return m.group(0)
            hits.append(("assigned_secret", value))
            return f"{m.group('key')}=[REDACTED:assigned_secret]"

        redacted = _ASSIGNED_SECRET.sub(_sub_assigned, redacted)
    return redacted, hits, severity


def redact_for_log(text: str, limit: int | None = None) -> str:
    """Make raw content safe to put in a Finding or the audit log.

    Independent of the ``secrets`` inspector's policy, so logs stay masked
    when that inspector is disabled. Redacts *before* truncating: cutting
    first can split a token, leaving a prefix no pattern recognizes.
    """
    redacted = redact_secrets(text)[0]
    return redacted if limit is None else redacted[:limit]


@register("secrets")
class SecretsInspector(Inspector):
    """Options: action (redact|deny|warn), entropy_check (bool),
    entropy_threshold (float), directions (list)."""

    def inspect(self, event: MCPEvent, session: SessionState) -> Iterable[Finding]:
        directions = self.opt("directions", ["request", "response"])
        if event.direction.value not in directions:
            return
        action = Action(self.opt("action", "redact"))
        entropy_check = bool(self.opt("entropy_check", True))
        threshold = float(self.opt("entropy_threshold", DEFAULT_ENTROPY_THRESHOLD))

        from ..jsonrpc import iter_strings

        for path, text in iter_strings(event.message):
            if path.split(".")[0] in _SKIP_PATHS or not text:
                continue
            redacted, hits, severity = redact_secrets(text, threshold if entropy_check else None)
            if not hits:
                continue
            kinds = sorted({k for k, _ in hits})
            yield Finding(
                inspector=self.name,
                category="secret",
                severity=severity,
                action=action,
                message=f"{len(hits)} secret(s) detected ({', '.join(kinds)})",
                location=path,
                evidence=", ".join(f"{k}:{mask(v)}" for k, v in hits[:5]),
                metadata={"replacement": redacted, "kinds": kinds},
            )

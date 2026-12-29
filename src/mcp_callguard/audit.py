"""Structured JSONL audit log.

One line per decision. The log never contains raw payloads by default —
only metadata, findings, and the verdict — so the audit trail itself doesn't
become a secondary secret store. Findings mask recognized secrets when they
are created, and are scrubbed again here as a backstop for custom inspectors.
Secrets with no recognizable shape are not caught. ``log_payloads: true``
opts into full-message capture for debugging, unmasked.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, TextIO

from .inspectors.secrets import redact_for_log
from .types import MCPEvent, Verdict

DEFAULT_AUDIT_DIR = Path(os.environ.get("MCP_CALLGUARD_HOME", "~/.mcp-callguard")).expanduser()


def _scrub(value: Any) -> Any:
    """Mask recognized secrets in every string, and drop ``replacement``:
    it holds the full rewritten message text, which is payload."""
    if isinstance(value, str):
        return redact_for_log(value)
    if isinstance(value, dict):
        return {k: _scrub(v) for k, v in value.items() if k != "replacement"}
    if isinstance(value, (list, tuple, set)):
        return [_scrub(v) for v in value]
    return value


class AuditLog:
    """Thread-safe append-only JSONL writer.

    ``path`` may be a file path, ``"-"`` for stderr (handy in stdio-wrapper
    mode where stdout belongs to the MCP protocol), or None to disable.
    """

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        config = config or {}
        self._lock = threading.Lock()
        self._log_payloads = bool(config.get("log_payloads", False))
        self._stream: TextIO | None = None
        self._path: Path | None = None

        raw_path = config.get("path", str(DEFAULT_AUDIT_DIR / "audit.jsonl"))
        if raw_path is None or config.get("enabled", True) is False:
            return
        if raw_path == "-":
            self._stream = sys.stderr
        else:
            self._path = Path(raw_path).expanduser()
            self._path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, event: MCPEvent, verdict: Verdict, extra: dict[str, Any] | None = None) -> None:
        entry: dict[str, Any] = {
            "ts": round(time.time(), 3),
            **event.to_dict(),
            "verdict": _scrub(verdict.to_dict()),
        }
        if extra:
            entry.update(extra)
        if self._log_payloads:
            entry["message"] = event.message
        self.write(entry)

    def write(self, entry: dict[str, Any]) -> None:
        if self._stream is None and self._path is None:
            return
        line = json.dumps(entry, ensure_ascii=False, default=str) + "\n"
        with self._lock:
            if self._stream is not None:
                self._stream.write(line)
                self._stream.flush()
            else:
                assert self._path is not None
                with self._path.open("a", encoding="utf-8") as fh:
                    fh.write(line)

    @property
    def path(self) -> Path | None:
        return self._path

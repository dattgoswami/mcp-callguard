"""Per-session state the firewall accumulates while traffic flows.

A "session" is one agent conversation/run. State lives in memory; the stdio
proxy has exactly one session, the HTTP proxy keys sessions off the
``Mcp-Session-Id`` / ``x-ferrum-session-id`` headers.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any


@dataclass
class PinnedTool:
    """Hash-pinned identity of a tool as first advertised."""

    server: str
    name: str
    digest: str
    description: str
    pinned_at: float = field(default_factory=time.time)


class RateWindow:
    """Sliding-window event counter (timestamps in a deque)."""

    def __init__(self) -> None:
        self._events: deque[float] = deque()

    def hit(self, now: float | None = None) -> None:
        self._events.append(now if now is not None else time.time())

    def count(self, window_seconds: float, now: float | None = None) -> int:
        now = now if now is not None else time.time()
        cutoff = now - window_seconds
        while self._events and self._events[0] < cutoff:
            self._events.popleft()
        return len(self._events)


@dataclass
class SessionState:
    session_id: str
    started_at: float = field(default_factory=time.time)
    #: (server, tool_name) -> pinned identity
    pinned_tools: dict[tuple[str, str], PinnedTool] = field(default_factory=dict)
    #: tool_name -> set of servers advertising it (shadowing detection)
    tool_owners: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    #: Set once an inspector sees untrusted/suspicious content enter context.
    tainted: bool = False
    taint_reasons: list[str] = field(default_factory=list)
    #: rate-limit windows, keyed by arbitrary counter name
    windows: dict[str, RateWindow] = field(default_factory=lambda: defaultdict(RateWindow))
    #: total tool calls this session
    tool_calls: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

    def taint(self, reason: str) -> None:
        self.tainted = True
        if reason not in self.taint_reasons:
            self.taint_reasons.append(reason)


class SessionStore:
    """Thread-safe map of session_id -> SessionState with idle expiry."""

    def __init__(self, ttl_seconds: float = 8 * 3600, max_sessions: int = 10_000) -> None:
        self._sessions: dict[str, SessionState] = {}
        self._last_seen: dict[str, float] = {}
        self._lock = threading.Lock()
        self._ttl = ttl_seconds
        self._max = max_sessions

    def get(self, session_id: str) -> SessionState:
        now = time.time()
        with self._lock:
            self._expire(now)
            state = self._sessions.get(session_id)
            if state is None:
                state = SessionState(session_id=session_id)
                self._sessions[session_id] = state
            self._last_seen[session_id] = now
            return state

    def _expire(self, now: float) -> None:
        if len(self._sessions) <= self._max:
            stale = [sid for sid, seen in self._last_seen.items() if now - seen > self._ttl]
        else:  # over capacity: drop oldest regardless of ttl
            by_age = sorted(self._last_seen.items(), key=lambda kv: kv[1])
            stale = [sid for sid, _ in by_age[: len(self._sessions) - self._max]]
        for sid in stale:
            self._sessions.pop(sid, None)
            self._last_seen.pop(sid, None)

    def __len__(self) -> int:
        return len(self._sessions)

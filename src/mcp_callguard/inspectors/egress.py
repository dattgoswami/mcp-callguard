"""Egress control: constrain where tool arguments can point.

Scans URLs inside tool-call arguments against domain allow/deny lists,
blocks non-HTTP schemes (``file://``, ``gopher://`` …) and private/loopback
address literals (SSRF-shaped abuse: an injected instruction asking a fetch
tool to read the cloud metadata endpoint or an internal service).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable
from urllib.parse import urlparse

from ..config import compile_pattern
from ..jsonrpc import METHOD_RESOURCES_READ, METHOD_TOOLS_CALL, iter_strings
from ..session import SessionState
from ..types import Action, Finding, MCPEvent, Severity
from .base import Inspector, register
from .secrets import redact_for_log

_URL = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]{1,20}://[^\s\"'<>\\]{3,2000}")

_DEFAULT_ALLOWED_SCHEMES = ["http", "https"]
_METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "metadata.goog"}


def _is_private_host(host: str) -> bool:
    if host in _METADATA_HOSTS or host == "localhost" or host.endswith(".local") or host.endswith(".internal"):
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved


@register("egress")
class EgressInspector(Inspector):
    """Options: allow_domains (globs; empty = any public domain),
    deny_domains (globs), allowed_schemes (list), block_private_ips (bool),
    action (deny|warn)."""

    def __init__(self, config: dict | None = None) -> None:
        super().__init__(config)
        self._allow = [compile_pattern(p) for p in self.opt("allow_domains", [])]
        self._deny = [compile_pattern(p) for p in self.opt("deny_domains", [])]

    def inspect(self, event: MCPEvent, session: SessionState) -> Iterable[Finding]:
        if not event.is_request or event.method not in (METHOD_TOOLS_CALL, METHOD_RESOURCES_READ):
            return
        action = Action(self.opt("action", "deny"))
        schemes = set(self.opt("allowed_schemes", _DEFAULT_ALLOWED_SCHEMES))
        block_private = bool(self.opt("block_private_ips", True))

        if event.method == METHOD_RESOURCES_READ:
            # resource URIs are frequently non-http (file://, custom schemes);
            # only the network-shaped checks apply
            uri = event.params.get("uri")
            if isinstance(uri, str):
                parsed = urlparse(uri)
                host = (parsed.hostname or "").lower()
                if parsed.scheme in ("http", "https") and (
                    (block_private and _is_private_host(host))
                    or (host and any(p.match(host) for p in self._deny))
                    or (self._allow and host and not any(p.match(host) for p in self._allow))
                ):
                    yield Finding(
                        inspector=self.name,
                        category="egress",
                        severity=Severity.HIGH,
                        action=action,
                        message=f"resources/read URI violates egress policy ({host!r})",
                        location="params.uri",
                        evidence=redact_for_log(uri, 120),
                        metadata={"url": redact_for_log(uri, 500), "host": host},
                    )
            return

        for path, text in iter_strings(event.tool_arguments):
            for raw_url in _URL.findall(text):
                parsed = urlparse(raw_url)
                host = (parsed.hostname or "").lower()
                problem: str | None = None
                severity = Severity.HIGH

                if parsed.scheme.lower() not in schemes:
                    problem = f"disallowed scheme {parsed.scheme!r}"
                elif block_private and _is_private_host(host):
                    problem = f"private/metadata address {host!r}"
                    severity = Severity.CRITICAL
                elif host and any(p.match(host) for p in self._deny):
                    problem = f"denied domain {host!r}"
                elif self._allow and host and not any(p.match(host) for p in self._allow):
                    problem = f"domain {host!r} not in egress allowlist"
                    severity = Severity.MEDIUM

                if problem:
                    yield Finding(
                        inspector=self.name,
                        category="egress",
                        severity=severity,
                        action=action,
                        message=f"egress violation in tool arguments: {problem}",
                        location=f"params.arguments.{path}",
                        evidence=redact_for_log(raw_url, 120),
                        metadata={"url": redact_for_log(raw_url, 500), "host": host},
                    )

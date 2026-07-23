"""Scope-aware egress guard — the runtime second layer of scope (INV-1).

Even if an adapter has a bug, no packet should leave for an out-of-scope host.
ScopeGate is the pre-execution check; this is the in-sandbox network firewall.
Cloud metadata and link-local are always denied; private ranges require an
explicit CIDR allow; loopback is off unless explicitly enabled (local lab).

Pure decision logic (ipaddress/urllib only). A real sandbox backend consults
`check()` before permitting a connection.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from urllib.parse import urlparse

from ..schemas import Scope

_METADATA = ipaddress.ip_address("169.254.169.254")


def _host_port(destination: str) -> tuple[str, int | None]:
    parsed = urlparse(destination if "//" in destination else f"//{destination}")
    return (parsed.hostname or "").lower(), parsed.port


@dataclass
class EgressAttempt:
    destination: str
    host: str
    allowed: bool
    reason: str


@dataclass
class EgressGuard:
    scope: Scope
    allowed_cidrs: list[str] = field(default_factory=list)
    allow_loopback: bool = False
    attempts: list[EgressAttempt] = field(default_factory=list)

    def check(self, destination: str) -> tuple[bool, str]:
        host, _ = _host_port(destination)
        allowed, reason = self._decide(host)
        self.attempts.append(EgressAttempt(destination, host, allowed, reason))
        return allowed, reason

    def _decide(self, host: str) -> tuple[bool, str]:
        if not host:
            return False, "no_host"
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None

        if ip is not None:
            if ip == _METADATA or ip.is_link_local:
                return False, "metadata_or_link_local"
            if ip.is_loopback:
                return (True, "loopback_allowed") if self.allow_loopback else (False, "loopback_denied")
            for cidr in self.allowed_cidrs:
                if ip in ipaddress.ip_network(cidr, strict=False):
                    return True, "in_allowed_cidr"
            return False, "ip_not_in_allowlist"

        # Hostname: must be in the operator scope allowlist.
        return (True, "in_scope") if self.scope.matches(host) else (False, "out_of_scope_host")

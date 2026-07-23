"""Sandbox specification + safety validation (plan 0.5 / INV-3 exec isolation).

Adapters run inside a constrained environment. This module defines the required
constraints and a deterministic `validate()` that refuses an unsafe spec. The
actual container backend (Docker / gVisor / Firejail) implements `SandboxBackend`
and enforces these plus the EgressGuard — the interface is identical either way,
so the backend choice is deferred without blocking the safety model.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from ..schemas import ToolAction
from .egress import EgressGuard


@dataclass
class SandboxSpec:
    read_only_root: bool = True
    ephemeral_workspace: bool = True
    docker_socket: bool = False          # must stay False
    host_credentials: bool = False       # must stay False
    cloud_metadata: bool = False         # must stay False
    package_manager: bool = False        # no runtime installs (INV-13)
    network: str = "egress_allowlist"    # "none" | "egress_allowlist"
    cpu_limit: float = 1.0
    mem_limit_mb: int = 1024
    timeout_seconds: int = 300
    max_output_bytes: int = 8_000_000

    def validate(self) -> list[str]:
        """Return the list of safety violations; empty means safe to launch."""
        problems: list[str] = []
        if self.docker_socket:
            problems.append("docker_socket_exposed")
        if self.host_credentials:
            problems.append("host_credentials_mounted")
        if self.cloud_metadata:
            problems.append("cloud_metadata_reachable")
        if self.package_manager:
            problems.append("package_manager_available")
        if not self.read_only_root:
            problems.append("writable_root")
        if self.network not in ("none", "egress_allowlist"):
            problems.append("unrestricted_network")
        if self.timeout_seconds <= 0:
            problems.append("no_timeout")
        if self.max_output_bytes <= 0:
            problems.append("no_output_cap")
        return problems


#: Safe defaults.
DEFAULT_SANDBOX = SandboxSpec()


class SandboxBackend(Protocol):
    """Real backends (Docker/gVisor/Firejail) implement this. They MUST enforce
    the SandboxSpec and route all network through the EgressGuard."""

    def run(
        self,
        action: ToolAction,
        argv: list[str],
        secrets: dict[str, str],
        spec: SandboxSpec,
        egress: EgressGuard,
    ) -> dict[str, Any]: ...

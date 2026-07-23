"""Fake adapter — drives the whole authorize→execute→audit loop with zero I/O.

Used to prove the composed chokepoint before any real tool exists (plan R0/0B:
"test with a fake adapter first"). The call counter lets tests assert that an
idempotent replay reuses the recorded result and does NOT re-run (INV-5).
"""

from __future__ import annotations

from typing import Any

from ...schemas import ToolAction


class FakeAdapter:
    def __init__(self, name: str = "fake", extra: dict[str, Any] | None = None):
        self.name = name
        self._extra = extra or {}
        self.calls = 0

    def run(self, action: ToolAction, secrets: dict[str, str]) -> dict[str, Any]:
        self.calls += 1
        return {
            "tool_run_id": f"run-{self.calls}",
            "adapter": self.name,
            "profile": action.profile,
            "targets": list(action.targets),
            "secrets_seen": sorted(secrets.keys()),  # references only, never values
            **self._extra,
        }

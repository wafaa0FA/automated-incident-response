"""Action adapters. This project ships only a simulated adapter.

The simulated adapter records what it would do and returns a result. It changes nothing. A real adapter (for example
one that calls an identity provider or a firewall API) would have to be written, reviewed and given its own
credentials; it is deliberately not included here.
"""
from __future__ import annotations

from dataclasses import dataclass, field


class AdapterError(RuntimeError):
    pass


@dataclass
class SimulatedAdapter:
    dry_run: bool = True
    calls: list[dict] = field(default_factory=list)

    ACTIONS = ("revoke_sessions", "reset_password", "disable_account", "isolate_host", "block_source")

    def run(self, action: str, target: str) -> dict:
        if action not in self.ACTIONS:
            raise AdapterError(f"no adapter for action {action!r}")
        record = {"action": action, "target": target, "dry_run": self.dry_run,
                  "status": "would_run" if self.dry_run else "simulated_done"}
        self.calls.append(record)
        return record

"""Simulated cloud control plane persisted to disk. Lets you run the full detect->decide->fix->verify
loop with zero cloud credentials. `locked` simulates org-policy/SCP/deny-assignments that silently
block a change; `outage` simulates expired credentials / API outage."""
from __future__ import annotations
import copy
from typing import Optional
from .base import Provider, ProviderError


class MockProvider(Provider):
    def __init__(self, cloud: str, state):
        self.cloud = cloud
        self.state = state
        self.file = f"mock_{cloud}.json"
        self.outage_file = f"mock_{cloud}.outage"

    def _load(self) -> list:
        return self.state.read(self.file, {"resources": []})["resources"]

    def _save(self, rs: list) -> None:
        self.state.write(self.file, {"resources": rs})

    def seed(self, resources: list) -> None:
        self._save([copy.deepcopy(r) for r in resources if r["cloud"] == self.cloud])

    def list_resources(self) -> list:
        if self.state.path(self.outage_file).exists():
            raise ProviderError("simulated outage: 401 ExpiredToken / API unreachable")
        return copy.deepcopy(self._load())

    def update(self, rtype, rid, patch) -> None:
        rs = self._load()
        for r in rs:
            if r["type"] == rtype and r["id"] == rid:
                for k, v in patch.items():
                    if k in r.get("locked", []):
                        continue  # silently ignored, like a deny-assignment would
                    r["attrs"][k] = copy.deepcopy(v)
                self._save(rs)
                return
        raise ProviderError(f"{self.cloud}:{rtype}:{rid} not found")

    def create(self, resource) -> None:
        rs = self._load()
        rs.append(copy.deepcopy(resource))
        self._save(rs)

    # --- attacker / careless-engineer simulation (bypasses locks) ---
    def force_update(self, rtype, rid, fn) -> None:
        rs = self._load()
        for r in rs:
            if r["type"] == rtype and r["id"] == rid:
                fn(r)
                self._save(rs)
                return
        raise ProviderError(f"{self.cloud}:{rtype}:{rid} not found")

    def force_delete(self, rtype, rid) -> None:
        self._save([r for r in self._load() if not (r["type"] == rtype and r["id"] == rid)])

    def set_outage(self, on: bool) -> None:
        p = self.state.path(self.outage_file)
        if on:
            p.write_text("down")
        elif p.exists():
            p.unlink()

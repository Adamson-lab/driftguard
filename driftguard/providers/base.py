from __future__ import annotations
from typing import Optional


class ProviderError(Exception):
    pass


class Provider:
    """Cloud adapter contract. Resources are normalised to:
    {cloud, type, id, native_type, attrs:{...canonical attributes...}}"""
    cloud = "?"

    def list_resources(self) -> list:
        raise NotImplementedError

    def get(self, rtype: str, rid: str) -> Optional[dict]:
        for r in self.list_resources():
            if r["type"] == rtype and r["id"] == rid:
                return r
        return None

    def update(self, rtype: str, rid: str, patch: dict) -> None:
        raise NotImplementedError

    def create(self, resource: dict) -> None:
        raise NotImplementedError

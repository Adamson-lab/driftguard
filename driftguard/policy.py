from __future__ import annotations
import copy
from pathlib import Path
from .state import read_json


class Policy:
    def __init__(self, data: dict):
        self.data = data
        self.defaults = data.get("defaults", {})
        self.settings = data.get("settings", {})
        self.rules = data.get("rules", [])

    @classmethod
    def load(cls, path) -> "Policy":
        data = read_json(Path(path))
        if data is None:
            raise FileNotFoundError(f"policy file not found: {path}")
        return cls(data)

    def rule_for(self, rtype: str, attr: str) -> dict:
        for want_exact in (True, False):
            for r in self.rules:
                if r["attr"] != attr:
                    continue
                types = r.get("types", [])
                if (rtype in types) if want_exact else ("*" in types):
                    return {**self.defaults, **copy.deepcopy(r)}
        return {**self.defaults, "id": "GEN-000", "title": f"Unclassified drift on '{attr}'"}

    def setting(self, name, default=None):
        return self.settings.get(name, default)

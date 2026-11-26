"""Tiny atomic JSON state store. Swap for DynamoDB/Cosmos/Firestore/Postgres in production."""
from __future__ import annotations
import json, os, tempfile
from datetime import datetime, timezone
from pathlib import Path


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def read_json(path, default=None):
    p = Path(path)
    if not p.exists():
        return default
    with open(p) as fh:
        return json.load(fh)


def write_json(path, obj) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=p.name, suffix=".tmp")
    with os.fdopen(fd, "w") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True, default=str)
    os.replace(tmp, p)


class State:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def path(self, name: str) -> Path:
        return self.root / name

    def read(self, name, default=None):
        return read_json(self.path(name), default)

    def write(self, name, obj) -> None:
        write_json(self.path(name), obj)

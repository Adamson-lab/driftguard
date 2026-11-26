"""Tamper-evident audit log: every entry is chained to the previous one by SHA-256,
or HMAC-SHA-256 when DRIFTGUARD_AUDIT_KEY is set. Anchor `audit head` to WORM storage
(S3 Object Lock / Azure immutable blob / GCS retention lock) to also detect tail truncation."""
from __future__ import annotations
import hashlib, hmac, json, os
from pathlib import Path
from typing import Callable, Optional

try:
    import fcntl  # POSIX only
except ImportError:  # pragma: no cover
    fcntl = None

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, path, key: Optional[str] = None, clock: Optional[Callable] = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.key = key if key is not None else os.environ.get("DRIFTGUARD_AUDIT_KEY")
        self.clock = clock

    def _ts(self) -> str:
        from .state import utcnow
        return (self.clock() if self.clock else utcnow()).isoformat(timespec="seconds")

    def _digest(self, payload: str, prev: str) -> str:
        msg = (prev + payload).encode()
        if self.key:
            return hmac.new(self.key.encode(), msg, hashlib.sha256).hexdigest()
        return hashlib.sha256(msg).hexdigest()

    @staticmethod
    def _payload(e: dict) -> str:
        core = {k: e[k] for k in ("seq", "ts", "actor", "event", "data")}
        return json.dumps(core, sort_keys=True, separators=(",", ":"), default=str)

    def entries(self) -> list:
        if not self.path.exists():
            return []
        with open(self.path) as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def append(self, event: str, actor: str = "driftguard", data: Optional[dict] = None) -> dict:
        with open(self.path, "a+") as fh:
            if fcntl:
                fcntl.flock(fh, fcntl.LOCK_EX)
            fh.seek(0)
            lines = [l for l in fh.read().splitlines() if l.strip()]
            last = json.loads(lines[-1]) if lines else None
            e = {"seq": (last["seq"] + 1) if last else 1, "ts": self._ts(), "actor": actor,
                 "event": event, "data": data or {}}
            e["prev"] = last["hash"] if last else GENESIS
            e["hash"] = self._digest(self._payload(e), e["prev"])
            fh.write(json.dumps(e, sort_keys=True, default=str) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
            if fcntl:
                fcntl.flock(fh, fcntl.LOCK_UN)
        return e

    def verify(self):
        prev, n = GENESIS, 0
        for e in self.entries():
            n += 1
            if e["seq"] != n:
                return False, n, f"sequence break at entry {n} (found seq {e['seq']}): entry deleted or reordered"
            if e["prev"] != prev:
                return False, n, f"chain break at seq {n}: previous-hash mismatch"
            if self._digest(self._payload(e), e["prev"]) != e["hash"]:
                return False, n, f"hash mismatch at seq {n}: entry modified (or wrong HMAC key)"
            prev = e["hash"]
        return True, n, "chain intact"

    def head(self) -> dict:
        es = self.entries()
        return {"seq": es[-1]["seq"], "hash": es[-1]["hash"]} if es else {"seq": 0, "hash": GENESIS}

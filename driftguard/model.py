from __future__ import annotations
import hashlib, json
from dataclasses import dataclass, asdict
from typing import Any, Optional

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def rkey(cloud: str, rtype: str, rid: str) -> str:
    return f"{cloud}:{rtype}:{rid}"


def finding_id(key: str, kind: str, attr: Optional[str], expected: Any) -> str:
    raw = json.dumps([key, kind, attr, expected], sort_keys=True, default=str)
    return "DG-" + hashlib.sha256(raw.encode()).hexdigest()[:10].upper()


@dataclass
class Finding:
    id: str
    rule_id: str
    title: str
    severity: str
    cloud: str
    rtype: str
    rid: str
    kind: str                # DRIFT | MISSING | UNMANAGED
    attr: Optional[str]
    expected: Any
    actual: Any
    remediation: str         # auto | approval | alert
    required_approvals: int
    protected: bool
    override_auto: bool
    controls: dict

    @property
    def key(self) -> str:
        return rkey(self.cloud, self.rtype, self.rid)

    def to_dict(self) -> dict:
        return asdict(self)


def finding_from_dict(d: dict) -> Finding:
    return Finding(**d)


def describe(f) -> str:
    d = f if isinstance(f, dict) else f.to_dict()
    if d["kind"] == "MISSING":
        return "resource deleted out-of-band"
    if d["kind"] == "UNMANAGED":
        return "not in baseline (shadow resource)"
    exp, act = d["expected"], d["actual"]
    if isinstance(exp, list) and isinstance(act, list):
        add = sorted(set(map(str, act)) - set(map(str, exp)))
        rem = sorted(set(map(str, exp)) - set(map(str, act)))
        parts = (["+" + ",".join(add)] if add else []) + (["-" + ",".join(rem)] if rem else [])
        return f"{d['attr']} {' '.join(parts)}"
    if isinstance(exp, dict):
        act = act if isinstance(act, dict) else {}
        bad = [k for k, v in exp.items() if act.get(k) != v]
        return f"{d['attr']} off: {','.join(bad)}"
    return f"{d['attr']}={act!r} (want {exp!r})"

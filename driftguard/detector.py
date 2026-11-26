"""Compare desired (baseline) vs actual (live) across clouds and emit policy-classified findings."""
from __future__ import annotations
from typing import List
from .model import Finding, finding_id, rkey, SEV_ORDER


def matches(exp, act) -> bool:
    if isinstance(exp, dict):
        return isinstance(act, dict) and all(k in act and act[k] == v for k, v in exp.items())
    if isinstance(exp, list):
        return isinstance(act, list) and sorted(map(str, exp)) == sorted(map(str, act))
    return exp == act


def _is_protected(tags, protected_tags: dict) -> bool:
    return bool(protected_tags) and isinstance(tags, dict) and all(tags.get(k) == v for k, v in protected_tags.items())


def _mk(policy, cloud, rtype, rid, kind, attr, expected, actual, protected) -> Finding:
    rule = policy.rule_for(rtype, attr or "")
    return Finding(
        id=finding_id(rkey(cloud, rtype, rid), kind, attr, expected), rule_id=rule["id"], title=rule["title"],
        severity=rule["severity"], cloud=cloud, rtype=rtype, rid=rid, kind=kind, attr=attr,
        expected=expected, actual=actual, remediation=rule["remediation"],
        required_approvals=int(rule.get("required_approvals", 1)), protected=protected,
        override_auto=bool(rule.get("protected_override_auto", False)), controls=rule.get("controls", {}))


def detect(desired: list, actual: list, policy) -> List[Finding]:
    ptags = policy.setting("protected_tags", {})
    d = {rkey(r["cloud"], r["type"], r["id"]): r for r in desired}
    a = {rkey(r["cloud"], r["type"], r["id"]): r for r in actual}
    out: List[Finding] = []
    for k, dr in d.items():
        prot = _is_protected(dr["attrs"].get("tags"), ptags)
        if k not in a:
            out.append(_mk(policy, dr["cloud"], dr["type"], dr["id"], "MISSING", "__missing__", None, None, prot))
            continue
        for attr, exp in dr["attrs"].items():
            act = a[k]["attrs"].get(attr)
            if not matches(exp, act):
                out.append(_mk(policy, dr["cloud"], dr["type"], dr["id"], "DRIFT", attr, exp, act, prot))
    for k, ar in a.items():
        if k in d:
            continue
        f = _mk(policy, ar["cloud"], ar["type"], ar["id"], "UNMANAGED", "__unmanaged__", None, None,
                _is_protected(ar["attrs"].get("tags"), ptags))
        if ar["attrs"].get("quarantined"):
            f.remediation = "alert"  # contained already; a human must adopt or delete it
            f.title += " (quarantined, awaiting disposition)"
        out.append(f)
    out.sort(key=lambda f: (SEV_ORDER.get(f.severity, 9), f.cloud, f.rid, f.attr or ""))
    return out

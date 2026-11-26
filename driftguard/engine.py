from __future__ import annotations
import copy
from datetime import datetime
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from . import notify
from .audit import AuditLog
from .detector import detect, matches
from .guardrails import build_plan
from .model import Finding, finding_from_dict, rkey, SEV_ORDER
from .policy import Policy
from .providers import build_providers
from .providers.mock import MockProvider
from .state import State, read_json, utcnow


class RemediationError(Exception):
    pass


class Context:
    def __init__(self, state_dir, baseline, policy, config, clock: Optional[Callable] = None, audit_key=None):
        self.clock = clock or utcnow
        self.state = State(state_dir)
        self.policy = Policy.load(policy)
        self.baseline = read_json(baseline)["resources"]
        self.providers = build_providers(read_json(config), self.state)
        self.audit = AuditLog(self.state.path("audit.jsonl"), key=audit_key, clock=self.clock)

    def now_iso(self) -> str:
        return self.clock().isoformat(timespec="seconds")

    def bump(self, key: str, n: int = 1) -> None:
        c = self.state.read("counters.json", {})
        c[key] = c.get(key, 0) + n
        self.state.write("counters.json", c)


def init_clouds(ctx: Context) -> int:
    n = 0
    for p in ctx.providers.values():
        if not isinstance(p, MockProvider):
            raise RuntimeError("init only seeds mock providers; live clouds are never overwritten")
        p.seed(ctx.baseline)
        n += sum(1 for r in ctx.baseline if r["cloud"] == p.cloud)
    for name in ("approvals.json", "first_seen.json", "failures.json", "resolved.json", "last_scan.json", "counters.json"):
        ctx.state.path(name).unlink(missing_ok=True)
    ctx.audit.append("INIT", "operator", {"resources": n})
    return n


def scan(ctx: Context) -> dict:
    by_cloud, errors = {}, {}
    baseline_clouds = {r["cloud"] for r in ctx.baseline}
    for cloud in sorted(baseline_clouds):
        p = ctx.providers.get(cloud)
        if p is None:
            errors[cloud] = "no provider configured"
            continue
        try:
            res = p.list_resources()
        except Exception as e:
            errors[cloud] = f"{type(e).__name__}: {e}"
            continue
        want = sum(1 for r in ctx.baseline if r["cloud"] == cloud)
        if not res and want:
            errors[cloud] = f"empty inventory but baseline has {want} resources: treated as visibility loss, NOT mass deletion"
            continue
        by_cloud[cloud] = res
    desired = [r for r in ctx.baseline if r["cloud"] in by_cloud]
    actual = [r for rs in by_cloud.values() for r in rs]
    findings = detect(desired, actual, ctx.policy)

    now = ctx.now_iso()
    seen = ctx.state.read("first_seen.json", {})
    ids = {f.id for f in findings}
    for f in findings:
        seen.setdefault(f.id, now)
    ctx.state.write("first_seen.json", {k: v for k, v in seen.items() if k in ids})

    approvals = ctx.state.read("approvals.json", {})
    voided = [i for i, e in approvals.items() if i not in ids and e["finding"]["cloud"] in by_cloud]  # never void during a blind spot
    for i in voided:
        ctx.audit.append("APPROVAL_VOIDED", "driftguard", {"finding": i, "why": "drift no longer present"})
        del approvals[i]
    ctx.state.write("approvals.json", approvals)

    result = {"ts": now, "findings": [f.to_dict() for f in findings], "errors": errors,
              "clouds_scanned": sorted(by_cloud), "first_seen": {k: v for k, v in seen.items() if k in ids}}
    ctx.state.write("last_scan.json", result)
    ctx.bump("scans")
    ctx.audit.append("SCAN", "driftguard", {"findings": len(findings), "clouds": sorted(by_cloud), "errors": errors,
                                            "critical": sum(1 for f in findings if f.severity == "critical")})
    for cloud, err in errors.items():
        ctx.audit.append("VISIBILITY_LOSS", "driftguard", {"cloud": cloud, "error": err})
        notify.send("visibility_loss", {"cloud": cloud, "error": err})
    return result


def _quarantine_patch(res: dict) -> dict:
    a, patch = res["attrs"], {"quarantined": True}
    if "public_access" in a:
        patch["public_access"] = False
    if "publicly_accessible" in a:
        patch["publicly_accessible"] = False
    if "ingress_rules" in a:
        patch["ingress_rules"] = []
    return patch


def execute(ctx: Context, f: Finding, mode: str) -> None:
    p = ctx.providers[f.cloud]
    before = p.get(f.rtype, f.rid)
    patch: dict = {}
    ctx.audit.append("REMEDIATION_STARTED", "driftguard", {"finding": f.id, "rule": f.rule_id, "resource": f.key,
                                                           "kind": f.kind, "mode": mode,
                                                           "before": (before or {}).get("attrs")})
    try:
        if f.kind == "MISSING":
            desired = next(r for r in ctx.baseline if rkey(r["cloud"], r["type"], r["id"]) == f.key)
            p.create(copy.deepcopy(desired))
        elif f.kind == "UNMANAGED":
            patch = _quarantine_patch(before)
            p.update(f.rtype, f.rid, patch)
        else:
            val = f.expected
            if isinstance(f.expected, dict):
                val = {**(f.actual if isinstance(f.actual, dict) else {}), **f.expected}
            patch = {f.attr: val}
            p.update(f.rtype, f.rid, patch)
        after = p.get(f.rtype, f.rid)
        if after is None:
            raise RemediationError("post-change verification failed: resource not found")
        if f.kind == "UNMANAGED":
            ok = bool(after["attrs"].get("quarantined"))
        elif f.kind == "MISSING":
            ok = True
        else:
            ok = matches(f.expected, after["attrs"].get(f.attr))
        if not ok:
            raise RemediationError("post-change verification failed (change did not stick: org policy / deny-assignment / eventual consistency?)")
    except Exception as e:
        rolled = False
        if before and f.kind != "MISSING" and patch:
            try:
                p.update(f.rtype, f.rid, {k: before["attrs"][k] for k in patch if k in before["attrs"]})
                rolled = True
            except Exception:
                pass
        fails = ctx.state.read("failures.json", {})
        fails[f.id] = fails.get(f.id, 0) + 1
        ctx.state.write("failures.json", fails)
        ctx.bump("remediation_failed")
        ctx.audit.append("REMEDIATION_FAILED", "driftguard", {"finding": f.id, "resource": f.key, "error": str(e),
                                                              "rolled_back": rolled, "attempt": fails[f.id]})
        notify.send("remediation_failed", {"finding": f.id, "resource": f.key, "error": str(e)})
        raise RemediationError(str(e)) from e

    now = ctx.now_iso()
    seen = ctx.state.read("first_seen.json", {})
    first = seen.get(f.id, now)
    secs = (ctx.clock() - datetime.fromisoformat(first)).total_seconds()
    res = ctx.state.read("resolved.json", [])
    res.append({"id": f.id, "resource": f.key, "severity": f.severity, "rule": f.rule_id, "first_seen": first,
                "resolved_at": now, "seconds": max(0.0, secs), "mode": mode})
    ctx.state.write("resolved.json", res)
    fails = ctx.state.read("failures.json", {})
    fails.pop(f.id, None)
    ctx.state.write("failures.json", fails)
    ap = ctx.state.read("approvals.json", {})
    if ap.pop(f.id, None) is not None:
        ctx.state.write("approvals.json", ap)
    ctx.bump("remediation_success")
    ctx.audit.append("REMEDIATION_SUCCEEDED", "driftguard", {"finding": f.id, "resource": f.key, "rule": f.rule_id, "mode": mode})


def remediate(ctx: Context, apply: bool = False, max_auto=None) -> dict:
    sc = scan(ctx)
    findings = [finding_from_dict(d) for d in sc["findings"]]
    approvals = ctx.state.read("approvals.json", {})
    failures = ctx.state.read("failures.json", {})
    plan = build_plan(findings, ctx.policy, approvals, failures, ctx.clock(), max_auto)
    out = {"scan": sc, "plan": plan, "executed": [], "failed": [], "queued": [], "halted": []}
    if not apply:
        return out
    for f, reason in plan.approval:
        if f.id not in approvals:
            approvals[f.id] = {"finding": f.to_dict(), "reason": reason, "requested_at": ctx.now_iso(), "approvals": []}
            ctx.audit.append("APPROVAL_REQUESTED", "driftguard", {"finding": f.id, "resource": f.key, "reason": reason,
                                                                  "required": f.required_approvals})
            notify.send("approval_requested", {"finding": f.id, "resource": f.key, "severity": f.severity})
            out["queued"].append(f.id)
        else:
            approvals[f.id]["reason"] = reason
    ctx.state.write("approvals.json", approvals)

    runnable = [(f, "auto") for f in plan.auto] + [(f, "approved") for f in plan.ready]
    consecutive, limit = 0, int(ctx.policy.setting("max_consecutive_failures", 2))
    for i, (f, mode) in enumerate(runnable):
        try:
            execute(ctx, f, mode)
            out["executed"].append(f.id)
            consecutive = 0
        except RemediationError:
            out["failed"].append(f.id)
            consecutive += 1
            if consecutive >= limit:
                out["halted"] = [x.id for x, _ in runnable[i + 1:]]
                ctx.audit.append("CIRCUIT_OPEN", "driftguard", {"after_failures": consecutive, "skipped": out["halted"]})
                notify.send("circuit_open", {"skipped": out["halted"]})
                break
    return out


def approve(ctx: Context, finding_id: str, by: str) -> dict:
    ap = ctx.state.read("approvals.json", {})
    if finding_id not in ap:
        raise KeyError(f"no pending approval for {finding_id}")
    if by.strip().lower() in ("driftguard", ""):
        raise PermissionError("the automation cannot approve its own changes")
    entry = ap[finding_id]
    if any(a["by"] == by for a in entry["approvals"]):
        raise PermissionError(f"{by} already approved {finding_id}: two-person rule needs a different approver")
    entry["approvals"].append({"by": by, "at": ctx.now_iso()})
    ctx.state.write("approvals.json", ap)
    ctx.bump("approvals_granted")
    need = entry["finding"]["required_approvals"]
    ctx.audit.append("APPROVAL_GRANTED", by, {"finding": finding_id, "count": len(entry["approvals"]), "required": need})
    return {"count": len(entry["approvals"]), "required": need}

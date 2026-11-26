"""Decision engine: WHICH findings may be auto-fixed right now, and which must wait for humans.
The guardrails are what make auto-remediation acceptable to a bank/federal change-control board."""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Tuple
from .model import Finding


@dataclass
class Plan:
    auto: List[Finding] = field(default_factory=list)
    ready: List[Finding] = field(default_factory=list)                    # human-approved, ready to run
    approval: List[Tuple[Finding, str]] = field(default_factory=list)
    deferred: List[Tuple[Finding, str]] = field(default_factory=list)     # retry next run (blast-radius cap)
    alert: List[Tuple[Finding, str]] = field(default_factory=list)


def _dt(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def active_freeze(policy, now: datetime):
    for w in policy.setting("freeze_windows", []):
        if _dt(w["start"]) <= now <= _dt(w["end"]):
            return w
    return None


def build_plan(findings, policy, approvals: dict, failures: dict, now: datetime, max_auto=None) -> Plan:
    plan = Plan()
    freeze = active_freeze(policy, now)
    cap = max_auto if max_auto is not None else int(policy.setting("max_auto_remediations_per_run", 10))
    max_attempts = int(policy.setting("max_attempts_per_finding", 2))
    for f in findings:
        have = len(approvals.get(f.id, {}).get("approvals", []))
        if f.remediation == "alert":
            plan.alert.append((f, "policy: alert-only (human disposition required)"))
        elif failures.get(f.id, 0) >= max_attempts:
            plan.alert.append((f, f"auto-remediation failed {failures[f.id]}x: escalated to humans"))
        elif have >= f.required_approvals:
            plan.ready.append(f)
        elif f.remediation == "approval":
            plan.approval.append((f, f"policy requires approval ({have}/{f.required_approvals})"))
        elif freeze and not f.override_auto:
            plan.approval.append((f, f"change freeze: {freeze.get('reason', 'active window')}"))
        elif f.protected and not f.override_auto:
            plan.approval.append((f, f"protected resource (tier0): approval {have}/{f.required_approvals}"))
        elif len(plan.auto) >= cap:
            plan.deferred.append((f, f"blast-radius cap ({cap}/run): deferred to next run"))
        else:
            plan.auto.append(f)
    return plan

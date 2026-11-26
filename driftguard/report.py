from __future__ import annotations
from collections import Counter, defaultdict
from .model import SEV_ORDER, describe


def _fmt_secs(s: float) -> str:
    return f"{s:.0f}s" if s < 120 else f"{s/60:.1f}m" if s < 7200 else f"{s/3600:.1f}h"


def executive_report(ctx) -> str:
    sc = ctx.state.read("last_scan.json", {"findings": [], "errors": {}, "ts": "n/a", "clouds_scanned": []})
    resolved = ctx.state.read("resolved.json", [])
    approvals = ctx.state.read("approvals.json", {})
    counters = ctx.state.read("counters.json", {})
    ok, n, msg = ctx.audit.verify()
    fails = ctx.state.read("failures.json", {})
    cap = int(ctx.policy.setting("max_attempts_per_finding", 2))
    F = sc["findings"]
    L = ["# DriftGuard Executive Posture Report", "",
         f"_Generated {ctx.now_iso()} | last scan {sc['ts']} | clouds scanned: {', '.join(sc['clouds_scanned']) or 'none'}_", ""]
    if sc["errors"]:
        L += ["> **VISIBILITY GAP**: " + "; ".join(f"{c}: {e}" for c, e in sc["errors"].items()),
              "> Resources in these clouds were NOT evaluated and NOT touched. Treat their posture as unknown.", ""]
    L += ["## Open findings by severity and cloud", "", "| Severity | " + " | ".join(sc["clouds_scanned"]) + " | Total |",
          "|---|" + "---|" * (len(sc["clouds_scanned"]) + 1)]
    for sev in SEV_ORDER:
        row = [sum(1 for f in F if f["cloud"] == c and f["severity"] == sev) for c in sc["clouds_scanned"]]
        L.append(f"| {sev} | " + " | ".join(map(str, row)) + f" | {sum(row)} |")
    L += ["", "## Open findings", "", "| ID | Sev | Cloud | Resource | Drift | Rule | Next action |", "|---|---|---|---|---|---|---|"]
    for f in F:
        pend = approvals.get(f["id"])
        if fails.get(f["id"], 0) >= cap:
            L.append(f"| {f['id']} | {f['severity']} | {f['cloud']} | {f['rtype']}/{f['rid']} | {describe(f)} | {f['rule_id']} | ESCALATED: auto-fix failed {fails[f['id']]}x |")
            continue
        nxt = (f"awaiting approval {len(pend['approvals'])}/{f['required_approvals']}" if pend else f["remediation"])
        L.append(f"| {f['id']} | {f['severity']} | {f['cloud']} | {f['rtype']}/{f['rid']} | {describe(f)} | {f['rule_id']} | {nxt} |")
    if not F:
        L.append("| - | - | - | - | none: environment matches baseline | - | - |")
    L += ["", "## Remediation performance", ""]
    if resolved:
        auto = sum(1 for r in resolved if r["mode"] == "auto")
        avg = sum(r["seconds"] for r in resolved) / len(resolved)
        L += [f"- Fixed: **{len(resolved)}** ({auto} fully automatic, {len(resolved) - auto} human-approved)",
              f"- Mean time to remediate (first seen -> verified fixed): **{_fmt_secs(avg)}**",
              f"- Failed attempts (rolled back, escalated): **{counters.get('remediation_failed', 0)}**"]
    else:
        L.append("- No remediations recorded yet.")
    L += ["", "## Compliance controls with open drift", ""]
    ctl = defaultdict(set)
    for f in F:
        for fw, ids in f["controls"].items():
            ctl[fw].update(ids)
    for fw in sorted(ctl):
        L.append(f"- **{fw}**: {', '.join(sorted(ctl[fw]))}")
    if not ctl:
        L.append("- none")
    L += ["", "## Audit integrity", "",
          f"- Hash-chained audit log: **{'INTACT' if ok else 'TAMPERING DETECTED'}** ({n} entries): {msg}",
          f"- Head anchor: `{ctx.audit.head()['hash'][:16]}...` (store in WORM storage to also detect truncation)", ""]
    return "\n".join(L)

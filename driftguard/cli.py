from __future__ import annotations
import argparse, json, os, sys, time
from pathlib import Path

from . import __version__, engine
from .injector import SCENARIOS, inject
from .model import SEV_ORDER, describe
from .report import executive_report

COL = {"critical": "1;31", "high": "31", "medium": "33", "low": "36"}
USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def c(txt, sev):
    return f"\033[{COL[sev]}m{txt}\033[0m" if USE_COLOR and sev in COL else txt


def table(rows, reason=None):
    if not rows:
        print("  (none)")
        return
    print(f"  {'ID':<14}{'SEV':<9}{'CLOUD':<7}{'RESOURCE':<42}{'DRIFT':<46}{'RULE':<8}")
    for f in rows:
        f = f if isinstance(f, dict) else f.to_dict()
        r = reason.get(f["id"]) if reason else None
        print(f"  {f['id']:<14}{c(f['severity'].upper(), f['severity']):<{9 + (len(c('x','low')) - 1 if USE_COLOR else 0)}}{f['cloud']:<7}"
              f"{(f['rtype'] + '/' + f['rid'])[:41]:<42}{describe(f)[:45]:<46}{f['rule_id']:<8}")
        if r:
            print(f"  {'':<14}-> {r}")


def build_ctx(a):
    return engine.Context(a.state, a.baseline, a.policy, a.config)


def cmd_init(a, ctx):
    n = engine.init_clouds(ctx)
    print(f"seeded {len(ctx.providers)} simulated clouds with {n} baseline resources; audit log started")


def cmd_scan(a, ctx):
    r = engine.scan(ctx)
    if a.json:
        print(json.dumps(r, indent=2))
    else:
        print(f"scanned {', '.join(r['clouds_scanned'])} | {len(r['findings'])} open findings")
        for cl, e in r["errors"].items():
            print(f"  !! {cl}: {e}\n     -> {cl} resources NOT evaluated and NOT touched (no false 'deleted' findings)")
        table(r["findings"])
    worst = min((SEV_ORDER[f["severity"]] for f in r["findings"]), default=99)
    if a.fail_on and worst <= SEV_ORDER[a.fail_on]:
        sys.exit(2)


def cmd_remediate(a, ctx):
    r = engine.remediate(ctx, apply=a.apply, max_auto=a.max_auto)
    p = r["plan"]
    for cl, e in r["scan"]["errors"].items():
        print(f"!! {cl}: {e} (skipped)")
    print(f"{'APPLYING' if a.apply else 'DRY-RUN (no changes made; add --apply)'}: "
          f"{len(r['scan']['findings'])} findings -> auto:{len(p.auto)} approved-ready:{len(p.ready)} "
          f"needs-approval:{len(p.approval)} deferred:{len(p.deferred)} alert-only:{len(p.alert)}")
    for title, rows in (("WILL AUTO-FIX", p.auto), ("APPROVED, WILL FIX", p.ready)):
        print(f"\n{title}"); table(rows)
    for title, rows in (("NEEDS HUMAN APPROVAL", p.approval), ("DEFERRED (blast-radius cap)", p.deferred), ("ALERT / ESCALATED", p.alert)):
        print(f"\n{title}"); table([f for f, _ in rows], {f.id: why for f, why in rows})
    if a.apply:
        print(f"\nRESULT: fixed={len(r['executed'])} failed+rolled-back={len(r['failed'])} "
              f"queued-for-approval={len(r['queued'])} halted-by-circuit-breaker={len(r['halted'])}")


def cmd_approvals(a, ctx):
    ap = ctx.state.read("approvals.json", {})
    if not ap:
        print("no pending approvals"); return
    for i, e in ap.items():
        f = e["finding"]
        who = ",".join(x["by"] for x in e["approvals"]) or "-"
        print(f"{i}  {f['severity'].upper():<9}{f['cloud']}/{f['rtype']}/{f['rid']:<28} {describe(f)[:40]:<41} {len(e['approvals'])}/{f['required_approvals']} [{who}]")


def cmd_approve(a, ctx):
    ap = ctx.state.read("approvals.json", {})
    ids = list(ap) if a.all else a.ids
    for i in ids:
        try:
            r = engine.approve(ctx, i, a.by)
            print(f"{i}: approved by {a.by} ({r['count']}/{r['required']})")
        except (KeyError, PermissionError) as e:
            print(f"{i}: REFUSED: {e}")


def cmd_inject(a, ctx):
    names = list(SCENARIOS) if a.all else a.scenario
    if not names:
        for k, (d, _) in SCENARIOS.items():
            print(f"  {k:<28}{d}")
        print(f"  {'outage-azure':<28}Azure credentials expire / API outage\n  {'heal-outage-azure':<28}Restore Azure API access"); return
    for n in inject(ctx, names):
        print(f"injected: {n}")


def cmd_audit(a, ctx):
    if a.action == "verify":
        ok, n, msg = ctx.audit.verify()
        print(f"{'OK' if ok else 'FAIL'}: {n} entries: {msg}")
        sys.exit(0 if ok else 3)
    elif a.action == "head":
        print(json.dumps(ctx.audit.head()))
    else:
        for e in ctx.audit.entries()[-a.n:]:
            print(f"{e['seq']:>4} {e['ts']} {e['actor']:<10} {e['event']:<22} {json.dumps(e['data'])[:110]}")


def cmd_report(a, ctx):
    md = executive_report(ctx)
    if a.out:
        Path(a.out).write_text(md); print(f"wrote {a.out}")
    else:
        print(md)


def cmd_watch(a, ctx):
    i = 0
    while a.iterations == 0 or i < a.iterations:
        r = engine.remediate(ctx, apply=a.apply)
        print(f"[{ctx.now_iso()}] findings={len(r['scan']['findings'])} fixed={len(r['executed'])} failed={len(r['failed'])}", flush=True)
        i += 1
        if a.iterations == 0 or i < a.iterations:
            time.sleep(a.interval)


def cmd_serve(a, ctx):
    from .server import make_server
    srv = make_server(ctx, a.host, a.port)
    print(f"metrics on http://{a.host}:{a.port}/metrics  (also /findings, /healthz)")
    srv.serve_forever()


def main(argv=None):
    ap = argparse.ArgumentParser(prog="driftguard", description="Cross-cloud drift detection and guard-railed auto-remediation")
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("--state", default=os.environ.get("DRIFTGUARD_STATE", ".state"))
    ap.add_argument("--baseline", default=os.environ.get("DRIFTGUARD_BASELINE", "baseline/desired_state.json"))
    ap.add_argument("--policy", default=os.environ.get("DRIFTGUARD_POLICY", "policies/policies.json"))
    ap.add_argument("--config", default=os.environ.get("DRIFTGUARD_CONFIG", "config/driftguard.json"))
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("init").set_defaults(fn=cmd_init)
    s = sp.add_parser("scan"); s.add_argument("--json", action="store_true"); s.add_argument("--fail-on", choices=list(SEV_ORDER)); s.set_defaults(fn=cmd_scan)
    s = sp.add_parser("remediate"); s.add_argument("--apply", action="store_true"); s.add_argument("--max-auto", type=int); s.set_defaults(fn=cmd_remediate)
    sp.add_parser("approvals").set_defaults(fn=cmd_approvals)
    s = sp.add_parser("approve"); s.add_argument("ids", nargs="*"); s.add_argument("--by", required=True); s.add_argument("--all", action="store_true"); s.set_defaults(fn=cmd_approve)
    s = sp.add_parser("inject"); s.add_argument("scenario", nargs="*"); s.add_argument("--all", action="store_true"); s.set_defaults(fn=cmd_inject)
    s = sp.add_parser("audit"); s.add_argument("action", choices=["verify", "head", "show"]); s.add_argument("-n", type=int, default=30); s.set_defaults(fn=cmd_audit)
    s = sp.add_parser("report"); s.add_argument("--out"); s.set_defaults(fn=cmd_report)
    s = sp.add_parser("watch"); s.add_argument("--interval", type=int, default=60); s.add_argument("--iterations", type=int, default=0); s.add_argument("--apply", action="store_true"); s.set_defaults(fn=cmd_watch)
    s = sp.add_parser("serve"); s.add_argument("--host", default="127.0.0.1"); s.add_argument("--port", type=int, default=9102); s.set_defaults(fn=cmd_serve)
    a = ap.parse_args(argv)
    a.fn(a, build_ctx(a))


if __name__ == "__main__":
    main()

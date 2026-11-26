import shutil, tempfile
from datetime import datetime, timezone
from pathlib import Path
from driftguard import engine
from driftguard.injector import inject

ROOT = Path(__file__).resolve().parent.parent
T0 = datetime(2026, 11, 26, 12, 0, tzinfo=timezone.utc)


def make_ctx(policy_edit=None, clock=None, audit_key=None):
    tmp = Path(tempfile.mkdtemp())
    pol = tmp / "policy.json"
    import json
    with open(ROOT / "policies/policies.json") as fh:
        p = json.load(fh)
    if policy_edit:
        policy_edit(p)
    with open(pol, "w") as fh:
        json.dump(p, fh)
    ctx = engine.Context(tmp / "state", ROOT / "baseline/desired_state.json", pol, ROOT / "config/driftguard.json",
                         clock=clock or (lambda: T0), audit_key=audit_key)
    engine.init_clouds(ctx)
    return ctx


def cleanup(ctx):
    shutil.rmtree(ctx.state.root.parent, ignore_errors=True)

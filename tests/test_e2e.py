import unittest
from helpers import make_ctx, cleanup, inject, engine
from driftguard.injector import SCENARIOS


class E2E(unittest.TestCase):
    def test_full_chaos_converges_with_humans_in_the_loop(self):
        ctx = make_ctx()
        inject(ctx, list(SCENARIOS))
        engine.remediate(ctx, apply=True)
        engine.remediate(ctx, apply=True)
        for fid in list(ctx.state.read("approvals.json")):
            engine.approve(ctx, fid, "alice")
        for fid in list(ctx.state.read("approvals.json")):
            try: engine.approve(ctx, fid, "bob")
            except PermissionError: pass
        engine.remediate(ctx, apply=True)
        left = {f["rule_id"] for f in engine.scan(ctx)["findings"]}
        self.assertEqual(left, {"STO-003", "RES-002"})   # locked-by-org-policy + quarantined shadow bucket: humans only
        self.assertTrue(ctx.audit.verify()[0])
        cleanup(ctx)


if __name__ == "__main__":
    unittest.main()

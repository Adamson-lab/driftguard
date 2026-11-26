import unittest
from datetime import datetime, timedelta, timezone
from helpers import make_ctx, cleanup, inject, engine, T0
from driftguard.providers.base import ProviderError


def get(ctx, cloud, rtype, rid):
    return ctx.providers[cloud].get(rtype, rid)["attrs"]


class RemediationTests(unittest.TestCase):
    def tearDown(self): cleanup(self.ctx)

    def test_dry_run_changes_nothing(self):
        self.ctx = make_ctx(); inject(self.ctx, ["public-bucket-aws"])
        r = engine.remediate(self.ctx, apply=False)
        self.assertEqual(len(r["plan"].auto), 1)
        self.assertTrue(get(self.ctx, "aws", "object_storage", "prod-customer-statements")["public_access"])

    def test_auto_fix_is_verified(self):
        self.ctx = make_ctx(); inject(self.ctx, ["public-bucket-aws", "open-rdp-azure"])
        r = engine.remediate(self.ctx, apply=True)
        self.assertEqual(len(r["executed"]), 2)
        self.assertFalse(get(self.ctx, "aws", "object_storage", "prod-customer-statements")["public_access"])
        self.assertEqual(engine.scan(self.ctx)["findings"], [])

    def test_protected_tier0_requires_approval_unless_exposure_rule(self):
        self.ctx = make_ctx(); inject(self.ctx, ["logging-off-aws", "db-public-aws"])
        r = engine.remediate(self.ctx, apply=True)
        self.assertEqual([f.rule_id for f in r["plan"].auto], ["DB-001"])   # exposure reduction auto even on tier0
        self.assertEqual([f.rule_id for f, _ in r["plan"].approval], ["STO-004"])
        self.assertFalse(get(self.ctx, "aws", "object_storage", "prod-audit-logs")["logging_enabled"])

    def test_two_person_rule(self):
        self.ctx = make_ctx(); inject(self.ctx, ["iam-wildcard-gcp"])
        r = engine.remediate(self.ctx, apply=True)
        fid = r["queued"][0]
        engine.approve(self.ctx, fid, "alice")
        with self.assertRaises(PermissionError): engine.approve(self.ctx, fid, "alice")
        with self.assertRaises(PermissionError): engine.approve(self.ctx, fid, "driftguard")
        self.assertEqual(engine.remediate(self.ctx, apply=True)["executed"], [])      # 1/2: still blocked
        engine.approve(self.ctx, fid, "bob")
        self.assertEqual(engine.remediate(self.ctx, apply=True)["executed"], [fid])
        self.assertNotIn("Allow:*:*", get(self.ctx, "gcp", "iam_policy", "bind-bq-analysts")["statements"])

    def test_blast_radius_cap_defers_not_drops(self):
        self.ctx = make_ctx(); inject(self.ctx, ["public-bucket-aws", "open-rdp-azure", "key-rotation-off-gcp"])
        r = engine.remediate(self.ctx, apply=True, max_auto=1)
        self.assertEqual((len(r["executed"]), len(r["plan"].deferred)), (1, 2))
        self.assertEqual(r["queued"], [])                     # deferral never creates approval work
        engine.remediate(self.ctx, apply=True, max_auto=5)
        self.assertEqual(engine.scan(self.ctx)["findings"], [])

    def test_failed_fix_rolls_back_then_escalates(self):
        self.ctx = make_ctx(); inject(self.ctx, ["locked-by-org-policy-gcp"])
        for _ in range(2):
            r = engine.remediate(self.ctx, apply=True)
            self.assertEqual(len(r["failed"]), 1)
        r = engine.remediate(self.ctx, apply=True)           # 3rd run: escalated, no more thrashing
        self.assertEqual((r["failed"], len(r["plan"].alert)), ([], 1))
        events = [e["event"] for e in self.ctx.audit.entries()]
        self.assertEqual(events.count("REMEDIATION_FAILED"), 2)

    def test_circuit_breaker_halts_run(self):
        def pol(p): p["settings"]["max_consecutive_failures"] = 1
        self.ctx = make_ctx(pol)
        inject(self.ctx, ["locked-by-org-policy-gcp", "public-bucket-aws"])
        self.ctx.providers["gcp"].force_update("object_storage", "gcs-analytics-landing",
                                               lambda r: r["attrs"].update(encryption_enabled=False, public_access=True) or r.update(locked=["versioning_enabled", "encryption_enabled", "public_access"]))
        r = engine.remediate(self.ctx, apply=True)
        self.assertIn("CIRCUIT_OPEN", [e["event"] for e in self.ctx.audit.entries()])
        self.assertTrue(r["halted"] or len(r["failed"]) >= 1)

    def test_change_freeze_blocks_auto_except_exposure_reduction(self):
        def pol(p):
            p["settings"]["freeze_windows"] = [{"start": (T0 - timedelta(hours=1)).isoformat(),
                                                "end": (T0 + timedelta(hours=1)).isoformat(), "reason": "year-end"}]
        self.ctx = make_ctx(pol); inject(self.ctx, ["key-rotation-off-gcp", "public-bucket-aws"])
        r = engine.remediate(self.ctx, apply=True)
        self.assertEqual([f.rule_id for f in r["plan"].auto], ["STO-001"])
        self.assertEqual([f.rule_id for f, _ in r["plan"].approval], ["KMS-001"])

    def test_missing_resource_recreated_after_approval(self):
        self.ctx = make_ctx(); inject(self.ctx, ["deleted-keyvault-azure"])
        fid = engine.remediate(self.ctx, apply=True)["queued"][0]
        engine.approve(self.ctx, fid, "alice")
        engine.remediate(self.ctx, apply=True)
        self.assertEqual(engine.scan(self.ctx)["findings"], [])

    def test_shadow_resource_quarantined_then_alert_only(self):
        self.ctx = make_ctx(); inject(self.ctx, ["shadow-bucket-gcp"])
        engine.remediate(self.ctx, apply=True)
        a = get(self.ctx, "gcp", "object_storage", "tmp-export-jdoe")
        self.assertTrue(a["quarantined"]); self.assertFalse(a["public_access"])
        r = engine.remediate(self.ctx, apply=True)
        self.assertEqual(len(r["plan"].alert), 1)

    def test_outage_does_not_void_pending_approvals(self):
        self.ctx = make_ctx(); inject(self.ctx, ["db-encryption-azure"])
        fid = engine.remediate(self.ctx, apply=True)["queued"][0]
        engine.approve(self.ctx, fid, "alice")
        inject(self.ctx, ["outage-azure"]); engine.scan(self.ctx)
        self.assertIn(fid, self.ctx.state.read("approvals.json"))        # sign-off survives the blind spot
        inject(self.ctx, ["heal-outage-azure"]); engine.scan(self.ctx)
        self.assertIn(fid, self.ctx.state.read("approvals.json"))

    def test_resolved_drift_voids_stale_approval(self):
        self.ctx = make_ctx(); inject(self.ctx, ["db-encryption-azure"])
        engine.remediate(self.ctx, apply=True)
        self.ctx.providers["azure"].force_update("database", "sql-trading", lambda r: r["attrs"].update(encryption_enabled=True))
        engine.scan(self.ctx)
        self.assertEqual(self.ctx.state.read("approvals.json"), {})


if __name__ == "__main__":
    unittest.main()

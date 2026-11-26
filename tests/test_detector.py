import unittest
from helpers import make_ctx, cleanup, inject, engine


class DetectorTests(unittest.TestCase):
    def setUp(self): self.ctx = make_ctx()
    def tearDown(self): cleanup(self.ctx)

    def test_clean_baseline_has_no_findings(self):
        self.assertEqual(engine.scan(self.ctx)["findings"], [])

    def test_public_bucket_is_critical_with_control_mapping(self):
        inject(self.ctx, ["public-bucket-aws"])
        f = engine.scan(self.ctx)["findings"]
        self.assertEqual(len(f), 1)
        self.assertEqual((f[0]["rule_id"], f[0]["severity"]), ("STO-001", "critical"))
        self.assertIn("AC-3", f[0]["controls"]["NIST-800-53"])

    def test_list_drift_reports_added_rule(self):
        inject(self.ctx, ["open-rdp-azure"])
        f = engine.scan(self.ctx)["findings"][0]
        self.assertEqual(f["rule_id"], "NET-001")
        self.assertIn("tcp/3389:0.0.0.0/0", f["actual"])

    def test_missing_and_unmanaged(self):
        inject(self.ctx, ["deleted-keyvault-azure", "shadow-bucket-gcp"])
        kinds = {x["kind"] for x in engine.scan(self.ctx)["findings"]}
        self.assertEqual(kinds, {"MISSING", "UNMANAGED"})

    def test_outage_does_not_create_false_missing_findings(self):
        inject(self.ctx, ["outage-azure"])
        r = engine.scan(self.ctx)
        self.assertIn("azure", r["errors"])
        self.assertEqual(r["findings"], [])
        self.assertNotIn("azure", r["clouds_scanned"])

    def test_empty_inventory_is_visibility_loss_not_mass_deletion(self):
        self.ctx.providers["gcp"].seed([])
        r = engine.scan(self.ctx)
        self.assertIn("gcp", r["errors"])
        self.assertEqual([f for f in r["findings"] if f["cloud"] == "gcp"], [])

    def test_extra_tags_are_not_drift_but_missing_required_tag_is(self):
        inject(self.ctx, ["tag-drift-gcp"])
        f = engine.scan(self.ctx)["findings"]
        self.assertEqual([x["rule_id"] for x in f], ["TAG-001"])


if __name__ == "__main__":
    unittest.main()

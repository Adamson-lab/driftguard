import json, unittest
from helpers import make_ctx, cleanup, inject, engine


class AuditTests(unittest.TestCase):
    def test_chain_verifies_and_detects_edit_delete(self):
        ctx = make_ctx(); inject(ctx, ["public-bucket-aws"]); engine.remediate(ctx, apply=True)
        self.assertTrue(ctx.audit.verify()[0])
        lines = ctx.audit.path.read_text().splitlines()
        # modify
        e = json.loads(lines[3]); e["data"]["tampered"] = True; lines[3] = json.dumps(e, sort_keys=True)
        ctx.audit.path.write_text("\n".join(lines) + "\n")
        ok, n, msg = ctx.audit.verify(); self.assertFalse(ok); self.assertIn("modified", msg)
        # delete a middle entry
        lines = [l for i, l in enumerate(lines) if i != 2]
        ctx.audit.path.write_text("\n".join(lines) + "\n")
        self.assertFalse(ctx.audit.verify()[0])
        cleanup(ctx)

    def test_hmac_key_required_to_verify(self):
        ctx = make_ctx(audit_key="s3cret"); ctx.audit.append("X")
        self.assertTrue(ctx.audit.verify()[0])
        ctx.audit.key = "wrong"
        self.assertFalse(ctx.audit.verify()[0])
        cleanup(ctx)


if __name__ == "__main__":
    unittest.main()

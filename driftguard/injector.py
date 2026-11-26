"""Drift generator for demos/chaos testing against the MOCK clouds. Mirrors real incident patterns."""
from __future__ import annotations
import copy


def _set(attr, val):
    def fn(r): r["attrs"][attr] = val
    return fn


def _add_rule(rule):
    def fn(r): r["attrs"]["ingress_rules"] = r["attrs"]["ingress_rules"] + [rule]
    return fn


def _add_stmt(s):
    def fn(r): r["attrs"]["statements"] = r["attrs"]["statements"] + [s]
    return fn


def _drop_tag(tag):
    def fn(r): r["attrs"]["tags"] = {k: v for k, v in r["attrs"]["tags"].items() if k != tag}
    return fn


def _lock(attr, val):
    def fn(r):
        r["attrs"][attr] = val
        r["locked"] = [attr]
    return fn


SCENARIOS = {
    "public-bucket-aws":    ("Engineer disables block-public-access on customer statements bucket",
                             lambda c: c["aws"].force_update("object_storage", "prod-customer-statements", _set("public_access", True))),
    "open-rdp-azure":       ("Break-glass rule opens RDP/SSH to the internet on core-banking NSG and is never removed",
                             lambda c: c["azure"].force_update("firewall", "nsg-core-banking", _add_rule("tcp/3389:0.0.0.0/0"))),
    "iam-wildcard-gcp":     ("Wildcard grant added to analytics binding (privilege escalation precursor)",
                             lambda c: c["gcp"].force_update("iam_policy", "bind-bq-analysts", _add_stmt("Allow:*:*"))),
    "encryption-off-azure": ("Storage account encryption setting toggled off during a migration",
                             lambda c: c["azure"].force_update("object_storage", "stcardholderdata", _set("encryption_enabled", False))),
    "logging-off-aws":      ("Audit-log bucket access logging disabled (attacker covering tracks)",
                             lambda c: c["aws"].force_update("object_storage", "prod-audit-logs", _set("logging_enabled", False))),
    "key-rotation-off-gcp": ("KMS key rotation switched off",
                             lambda c: c["gcp"].force_update("kms_key", "kms-pii", _set("rotation_enabled", False))),
    "db-public-aws":        ("Ledger database flipped to publicly accessible for a 'quick test'",
                             lambda c: c["aws"].force_update("database", "rds-ledger", _set("publicly_accessible", True))),
    "db-encryption-azure":  ("Trading DB restored from an unencrypted snapshot",
                             lambda c: c["azure"].force_update("database", "sql-trading", _set("encryption_enabled", False))),
    "shadow-bucket-gcp":    ("Shadow public bucket with data export created outside IaC",
                             lambda c: c["gcp"].create({"cloud": "gcp", "type": "object_storage", "id": "tmp-export-jdoe",
                                                        "native_type": "google_storage_bucket",
                                                        "attrs": {"public_access": True, "encryption_enabled": False,
                                                                  "versioning_enabled": False, "logging_enabled": False,
                                                                  "tags": {"owner": "unknown"}}})),
    "deleted-keyvault-azure": ("Key vault key deleted out-of-band",
                             lambda c: c["azure"].force_delete("kms_key", "kv-hsm-keys")),
    "tag-drift-gcp":        ("Ownership tag stripped (breaks chargeback + incident routing)",
                             lambda c: c["gcp"].force_update("object_storage", "gcs-analytics-landing", _drop_tag("owner"))),
    "locked-by-org-policy-gcp": ("Versioning disabled AND a deny-policy blocks the fix: tests rollback + escalation",
                             lambda c: c["gcp"].force_update("object_storage", "gcs-analytics-landing", _lock("versioning_enabled", False))),
}


def inject(ctx, names):
    clouds = {k: v for k, v in ctx.providers.items()}
    done = []
    for n in names:
        if n == "outage-azure":
            clouds["azure"].set_outage(True)
        elif n == "heal-outage-azure":
            clouds["azure"].set_outage(False)
        else:
            SCENARIOS[n][1](clouds)
        done.append(n)
        ctx.audit.append("DRIFT_INJECTED", "chaos", {"scenario": n})
    return done

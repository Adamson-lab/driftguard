# Architecture notes

## Canonical model
Every cloud-native object is normalised to `{cloud, type, id, native_type, attrs}`.
`type` is one of `object_storage` (S3 / Storage account / GCS), `firewall` (Security Group / NSG / VPC firewall),
`iam_policy` (role policy / role assignment / IAM binding), `kms_key` (KMS / Key Vault / Cloud KMS), `database` (RDS / Azure SQL / Spanner/Cloud SQL).
One rule, `STO-001`, therefore protects all three clouds. Adapters own the translation, the engine never sees native APIs.

## Comparison semantics (`detector.matches`)
- **scalars**: equality
- **lists**: compared as sets of strings (order-insensitive); drift output shows `+added -removed`
- **dicts (tags)**: *subset* match. Required tags must be present with the right value. Extra tags are not drift.
- attributes not in the baseline are ignored (we only police what we manage)

## Finding identity
`DG-` + hash(resource key, kind, attr, **expected** value). Actual value is excluded so a finding keeps its ID (and its approvals) while the live value changes.
When drift disappears for any reason, its approvals are voided and audited.

## Why verify-after-write
Cloud APIs return 200 for changes that are later overridden (SCPs, Azure Policy deny assignments, org constraints, eventual consistency, other controllers).
The engine re-reads the live value and only counts a fix when it matches; otherwise it restores the previous value.

## Failure semantics
| Condition | Result |
|---|---|
| Provider list raises | cloud skipped, `VISIBILITY_LOSS` audited + alerted, nothing remediated there |
| Provider returns 0 resources but baseline expects N | treated identically (credential/permission problem, not deletion) |
| Write fails or verify fails | rollback, `REMEDIATION_FAILED`, failure counter++ |
| 2 consecutive failures in a run | `CIRCUIT_OPEN`, rest of run skipped |
| 2 failed attempts on one finding | finding becomes alert-only (escalated) |

## Scaling path
Per-account/subscription/project provider instances (assume-role / federated identity), shard by cloud account, single leader via lease (K8s Lease / DynamoDB),
state in Postgres/DynamoDB, audit log shipped to WORM + SIEM, `/metrics` scraped by Prometheus with alerts on
`driftguard_cloud_visibility == 0` and `driftguard_open_findings{severity="critical"} > 0`.

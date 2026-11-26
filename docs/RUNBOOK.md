# Runbook

## Rollout (do not skip phases)
| Phase | Weeks | Mode | Exit criteria |
|---|---|---|---|
| 1. Observe | 1-2 | `scan` only, one non-prod account per cloud | Baseline gaps fixed; false-positive rate < 5% |
| 2. Alert | 3-4 | `scan` on schedule + webhook to SOC; `/metrics` dashboards | On-call trusts the signal; MTTD measured |
| 3. Auto-fix low risk | 5-8 | Set only tags, versioning, logging to `auto` in non-prod | Zero failed rollbacks for 2 weeks |
| 4. Auto-fix exposure | 9-12 | `STO-001`, `NET-001`, `DB-001` to `auto` incl. prod (exposure-reducing only) | CAB approval recorded; kill switch tested |
| 5. Approval workflows | 12+ | IAM, encryption, recreate via ticket-bound approvals | ITSM integration live |

## Kill switch
Stop the CronJob (`kubectl -n security-automation patch cronjob driftguard-remediate -p '{"spec":{"suspend":true}}'`)
or set a freeze window in `policies/policies.json`. Findings continue to be detected and alerted.

## Least-privilege (AWS example)
Read: `s3:GetBucket*`, `s3:ListAllMyBuckets`, `ec2:DescribeSecurityGroups`.
Write (exactly): `s3:PutBucketPublicAccessBlock`, `s3:PutEncryptionConfiguration`, `s3:PutBucketVersioning`, `s3:PutBucketLogging`,
`s3:PutBucketTagging`, `ec2:RevokeSecurityGroupIngress`, `ec2:AuthorizeSecurityGroupIngress`.
Nothing that deletes data. Add an SCP that denies the remediator role everything else.

## Alert triage
| Alert | Meaning | Action |
|---|---|---|
| `VISIBILITY_LOSS` | A cloud could not be read | Fix credentials/permissions. Posture there is *unknown*, not clean |
| `REMEDIATION_FAILED` | Fix did not stick; rolled back | Look for SCP/Azure Policy/org constraint or a competing controller |
| `CIRCUIT_OPEN` | Consecutive failures | Stop, investigate common cause before re-enabling |
| `APPROVAL_REQUESTED` | Human decision needed | Approve in ITSM; two-person items need two people |
| Quarantined shadow resource | Contained, not resolved | Adopt into IaC or delete |

## Verifying the audit log
`driftguard audit verify` (exit 0 ok, 3 tampered). Nightly: `driftguard audit head` and write the output to WORM storage.

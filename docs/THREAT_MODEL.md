# Threat model (STRIDE-oriented)

DriftGuard holds write access to production. It is itself a high-value target; treat it like a privileged identity.

| Threat | Vector | Mitigation in this repo | Residual / your job |
|---|---|---|---|
| **Spoofing** an approver | Anyone runs `approve --by alice` | Distinct-approver count; automation cannot self-approve | Bind approvals to SSO identity (ServiceNow/Slack app with OIDC). The CLI trusts `--by` and is a demo shim |
| **Tampering** with history | Edit/delete audit lines | Hash chain + optional HMAC; `audit verify` exits 3 | Tail truncation: anchor `audit head` to S3 Object Lock / immutable blob / GCS retention lock |
| **Tampering** with baseline | Attacker edits baseline to legitimise their change | Baseline lives in Git | Protected branch, signed commits, 2-reviewer CODEOWNERS on `baseline/` and `policies/` |
| **Repudiation** | "The tool did it" | Every action has before-state, actor, rule, mode | Ship audit to SIEM |
| **Information disclosure** | Audit holds resource attributes | No secrets are read or stored | Encrypt state volume; restrict read access |
| **Denial of service** | Attacker triggers mass drift to force a flood of changes | Blast-radius cap, circuit breaker, retry ceiling | Alert when findings/hour spikes |
| **Remediator as attack path** | Poisoned baseline makes tool open a firewall | Baseline-driven *toward* secure state only if baseline is reviewed | Add a rule-level "never widen exposure" check for live adapters before enabling auto |
| **Elevation of privilege** | Stolen remediator credentials | Workload identity, no long-lived keys, read broadly / write narrowly | Scope IAM write to the exact actions in the runbook; SCP deny on everything else |
| **Observability loss** | Expired token looks like "all resources deleted" | Fail-closed visibility-loss path (tested) | Page on `driftguard_cloud_visibility == 0` |

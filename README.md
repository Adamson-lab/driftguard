# DriftGuard: cross-cloud drift detection and guard-railed auto-remediation

Detects when live AWS / Azure / GCP infrastructure diverges from its approved baseline, decides **what may be fixed
automatically and what needs humans**, fixes it, **verifies the fix (or rolls back)**, and writes a **tamper-evident audit trail**.

Built for environments where an unreviewed change is an incident: banks (PCI-DSS, SOX, FFIEC), federal / FedRAMP / FISMA
(NIST 800-53), parastatals, and Fortune 100 platforms with hundreds of cloud accounts.

> Runs **live, today, with zero credentials** against simulated AWS/Azure/GCP control planes (`make demo`).
> A reference **boto3 adapter** (S3 + security groups) is included for a sandbox AWS account. See [Status](#status-what-is-and-isnt-production-ready).

## Why this exists: the executive problem

| Failure mode | What actually happens | What DriftGuard does |
|---|---|---|
| "Quick test" makes a bucket/DB public | Exposure sits for days until the next audit | Reverts in one cycle, even on tier-0 (exposure reduction is always safe) |
| Break-glass rule opens RDP/SSH to 0.0.0.0/0 and is never closed | Standing internet-facing admin port | Revokes the extra rule, verifies, audits |
| Attacker disables logging to cover tracks | Blind spot during an intrusion | Re-enables logging; tier-0 needs 1 approval |
| Wildcard IAM grant | Privilege-escalation precursor | **Never auto-reverted**: needs two different approvers (two-person rule) |
| Resource deleted out-of-band | Silent loss of a control (KMS key, logging) | Flags it; recreation is approval-gated |
| Shadow bucket created outside IaC | Unowned, public data store | Quarantines (blocks public access), then escalates to a human to adopt/delete |
| **Cloud credentials expire or API outage** | A naive tool sees "nothing exists" and mass-"fixes" | Marks the cloud **visibility-lost**, evaluates nothing, touches nothing, alerts |
| Auto-fix blocked by org policy | Remediation loop thrashes forever | Verifies, **rolls back**, retries twice, then escalates to humans |

## Architecture

```mermaid
flowchart LR
  subgraph Truth["Source of truth"]
    GIT[("Git baseline<br/>(Terraform state / GitOps)")]
    POL[("Policy as code<br/>rules + guardrails")]
  end
  subgraph Clouds["Live clouds (read + narrowly scoped write)"]
    AWS["AWS adapter"]
    AZ["Azure adapter"]
    GCP["GCP adapter"]
  end
  GIT --> DET
  AWS --> NORM
  AZ --> NORM
  GCP --> NORM
  NORM["Normalise to canonical model<br/>(object_storage, firewall, iam_policy, kms_key, database)"] --> DET
  DET["Drift detector<br/>DRIFT / MISSING / UNMANAGED"] --> CLS
  POL --> CLS
  CLS["Classify<br/>severity + control mapping<br/>(NIST, CIS, PCI, FedRAMP)"] --> GR
  GR{"Guardrails<br/>freeze, tier-0, blast radius,<br/>two-person, circuit breaker"}
  GR -->|auto| EXE["Remediate -> verify -> rollback on failure"]
  GR -->|needs humans| APR[("Approval queue<br/>N distinct approvers")]
  GR -->|alert only| SOC["SOC / on-call webhook"]
  APR -->|approved| EXE
  EXE --> Clouds
  EXE --> AUD[("Hash-chained audit log<br/>HMAC, WORM-anchored")]
  DET --> AUD
  CLS --> MET["/metrics (Prometheus)<br/>executive report"]
```

## The decision flow (this is what a change-control board signs off on)

```mermaid
flowchart TD
  F([Finding]) --> A{"Rule says<br/>alert-only?"}
  A -- yes --> ALERT[Alert humans]
  A -- no --> E{"Failed >= 2 times<br/>already?"}
  E -- yes --> ALERT2[Escalate: stop retrying]
  E -- no --> H{"Enough distinct<br/>human approvals?"}
  H -- yes --> RUN[Execute]
  H -- no --> P{"Rule requires<br/>approval?"}
  P -- yes --> Q[Queue for approval]
  P -- no --> FZ{"Change freeze and<br/>not exposure-reducing?"}
  FZ -- yes --> Q
  FZ -- no --> T{"Tier-0 resource and<br/>not exposure-reducing?"}
  T -- yes --> Q
  T -- no --> B{"Blast-radius cap<br/>reached this run?"}
  B -- yes --> D[Defer to next run]
  B -- no --> RUN
  RUN --> V{"Verify live state<br/>matches baseline?"}
  V -- yes --> OK([Fixed, MTTR recorded, audited])
  V -- no --> RB["Roll back, count failure,<br/>maybe open circuit breaker"]
```

## Finding lifecycle

```mermaid
stateDiagram-v2
  [*] --> Detected
  Detected --> Auto: policy allows
  Detected --> PendingApproval: tier0 / freeze / policy
  Detected --> Alerted: alert-only
  PendingApproval --> Approved: N distinct approvers
  PendingApproval --> Voided: drift fixed by someone else
  Approved --> Executing
  Auto --> Executing
  Executing --> Verified: live state matches
  Executing --> RolledBack: verification failed
  RolledBack --> Auto: attempt < 2
  RolledBack --> Escalated: attempt >= 2
  Verified --> [*]
  Voided --> [*]
  Escalated --> [*]
  Alerted --> [*]
```

## One remediation, end to end

```mermaid
sequenceDiagram
  autonumber
  participant S as Scheduler (CronJob)
  participant D as DriftGuard
  participant C as Cloud API
  participant A as Audit log
  participant H as Humans / SOC
  S->>D: remediate --apply
  D->>C: list resources (3 clouds)
  alt cloud unreadable or empty
    D->>A: VISIBILITY_LOSS (touch nothing)
    D->>H: alert
  end
  D->>D: diff vs baseline, classify, apply guardrails
  D->>C: snapshot "before" state
  D->>A: REMEDIATION_STARTED (with before-state)
  D->>C: apply minimal patch
  D->>C: re-read and verify
  alt verified
    D->>A: REMEDIATION_SUCCEEDED (MTTR)
  else not verified
    D->>C: rollback to snapshot
    D->>A: REMEDIATION_FAILED
    D->>H: alert
  end
```

## Quick start (60 seconds, no cloud account)

```bash
git clone <this repo> && cd driftguard
make test        # 22 tests: detection, guardrails, rollback, two-person rule, audit tamper detection
make demo        # full scripted incident: inject 12 drifts -> detect -> fix -> approvals -> report
```

Drive it by hand:

```bash
python3 -m driftguard init                         # seed simulated clouds from baseline/desired_state.json
python3 -m driftguard inject                       # list the 12 incident scenarios (+ outage)
python3 -m driftguard inject public-bucket-aws open-rdp-azure
python3 -m driftguard scan --fail-on high          # exit 2 if high/critical drift (CI gate)
python3 -m driftguard remediate                    # DRY-RUN: shows plan + reasons
python3 -m driftguard remediate --apply --max-auto 3
python3 -m driftguard approvals
python3 -m driftguard approve DG-XXXX --by alice
python3 -m driftguard audit verify                 # exit 3 if the chain was altered
python3 -m driftguard report --out posture.md
python3 -m driftguard serve                        # :9102 /metrics /findings /healthz
```

## Guardrails (the part that makes auto-remediation acceptable in regulated shops)

| Guardrail | Behaviour |
|---|---|
| **Dry-run by default** | `remediate` changes nothing without `--apply` |
| **Policy per rule** | `auto` / `approval` / `alert`, severity, N required approvers, framework mapping |
| **Tier-0 protection** | Resources tagged `criticality=tier0` never auto-change, *except* rules marked `protected_override_auto` (exposure-reducing: block public access, close internet ingress) |
| **Two-person rule** | `required_approvals: 2` needs two *different* humans; the automation cannot approve itself |
| **Change freeze windows** | Auto-fixes pause (exposure-reducing ones excepted); explicit human approval still works |
| **Blast-radius cap** | Max N auto-fixes per run; the rest are deferred, not dropped |
| **Verify + rollback** | Every change is re-read from the live API; a failed verification restores the prior value |
| **Circuit breaker** | N consecutive failures halt the run and alert |
| **Retry ceiling** | After 2 failed attempts a finding escalates to humans instead of thrashing |
| **Fail-closed on blindness** | API error or empty inventory => cloud skipped, never "mass deleted" |
| **Tamper-evident audit** | SHA-256 chain (HMAC with `DRIFTGUARD_AUDIT_KEY`); `audit head` anchors to WORM storage |
| **Structure goes through IaC** | Recreating a deleted resource is approval-gated, and the live AWS adapter refuses and points you to your pipeline |

## Repo map

```
baseline/desired_state.json   approved state (16 resources, 3 clouds). Generate from Terraform in production
policies/policies.json        13 rules: severity, auto/approval/alert, approvers, NIST/CIS/PCI/FedRAMP mapping
driftguard/detector.py        diff engine (DRIFT / MISSING / UNMANAGED, set semantics for lists)
driftguard/guardrails.py      the decision flow above
driftguard/engine.py          scan, execute (verify+rollback), approve, circuit breaker
driftguard/audit.py           hash-chained / HMAC audit log
driftguard/providers/         mock (offline) + aws (boto3 reference); add azure.py / gcp.py the same way
driftguard/injector.py        12 incident scenarios + API outage
deploy/kubernetes/            hardened CronJob, IRSA / workload identity, no long-lived keys
docs/                         architecture, threat model, runbook, compliance mapping, executive brief
```

## Status: what is and isn't production-ready

**Real and tested here (21 offline tests, full demo):** detection, classification, guardrails, approval workflow, verify/rollback,
circuit breaker, outage handling, audit chain, metrics, reports, CLI, container, K8s manifest.

**Not done, and I'd rather you know now:**
- The AWS adapter (`providers/aws.py`) is a reference implementation covering S3 and security groups. It compiles but was **not run against a real account**; test it in a sandbox first.
- No live Azure or GCP adapters yet. They are simulated. The adapter contract is 4 methods (`list_resources`, `get`, `update`, `create`).
- State is JSON files. At scale, move it to a database and run a single leader.
- Baseline here is a hand-written JSON file. In production, generate it from Terraform state or your GitOps repo.
- Approvals are a CLI/JSON queue. Wire `approve` to your ITSM (ServiceNow/Jira) or ChatOps for identity-bound approvals.

See [docs/RUNBOOK.md](docs/RUNBOOK.md) for the rollout path (observe -> alert -> auto-low-risk -> auto-critical).

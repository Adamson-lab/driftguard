# Executive brief: cloud drift as a board-level control gap

**The risk.** Infrastructure-as-code proves what you *intended*. Drift is the gap between that and what is *running*.
Most cloud exposure incidents are misconfigurations, not zero-days, and they persist for as long as detection-to-fix takes.
That interval is the exposure window this program shrinks.

**Why existing tooling falls short.** Posture scanners report; they rarely fix. Fixers are rarely trusted in regulated environments
because they lack approvals, rollback, blast-radius limits, and evidence a regulator will accept.

**What this delivers**
1. One baseline and one policy language across AWS, Azure and GCP.
2. Auto-remediation limited to changes that are safe by construction (exposure-reducing), human approval for everything else.
3. Evidence: every action has who/what/why/before-state in a tamper-evident log mapped to NIST/PCI/FedRAMP controls.
4. Safe failure: if the tool is blind, it stops. If a fix does not stick, it rolls back and escalates.

**Metrics to hold the program to** (measure your own baseline first; do not adopt anyone else's numbers)
- MTTD and MTTR per severity (emitted by the report)
- % of findings remediated without human touch, % requiring approval
- Drift half-life per cloud account
- Visibility coverage: % of accounts readable on the last scan (`driftguard_cloud_visibility`)
- Failed/rolled-back remediation rate (target: trending to zero, never hidden)

**Decisions requested**
- Sponsor a 90-day phased rollout (see RUNBOOK) beginning with observe-only.
- Mandate Git-reviewed baselines (protected branch + 2 reviewers) as the single source of truth.
- Approve the *principle* that exposure-reducing fixes may execute without a ticket, with all other changes approval-gated.
- Fund SSO/ITSM integration so approvals are identity-bound.

**Likely objections**
- *"Auto-fix might break production."* Only exposure-reducing changes are auto; all changes are verified with rollback; blast-radius and circuit breaker cap damage; kill switch is one command.
- *"What if the tool is compromised?"* See THREAT_MODEL: scoped write permissions, workload identity, reviewed baseline, tamper-evident log.
- *"Will an outage cause chaos?"* Tested behavior: loss of visibility halts action for that cloud and alerts.

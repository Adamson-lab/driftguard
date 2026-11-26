#!/usr/bin/env bash
# End-to-end live demo on simulated AWS+Azure+GCP. No credentials, no network.
set -euo pipefail
cd "$(dirname "$0")/.."
export DRIFTGUARD_STATE="${DRIFTGUARD_STATE:-.state-demo}"
DG="python3 -m driftguard"
step() { printf '\n\033[1;36m=== %s ===\033[0m\n' "$*"; }

rm -rf "$DRIFTGUARD_STATE"
step "1. Seed three clouds from the baseline (actual == desired)";           $DG init
step "2. Scan: clean";                                                       $DG scan
step "3. Attackers + well-meaning engineers create 12 real-world drifts";    $DG inject --all
step "4. Scan: what executives should be worried about";                     $DG scan || true
step "5. DRY-RUN: what the engine WOULD do, and why (no changes)";           $DG remediate
step "6. APPLY with blast-radius cap = 3 (rest deferred, not dropped)";      $DG remediate --apply --max-auto 3 | tail -4
step "7. APPLY again: remaining auto-fixes; one is blocked by org policy -> rolled back"; $DG remediate --apply | tail -3
step "8. Pending human approvals (tier0, IAM, deleted resources)";           $DG approvals
step "9. Two-person rule: alice approves; alice cannot approve twice";       $DG approve --all --by alice; echo "-- alice tries again:"; $DG approve --all --by alice 2>&1 | sed -n 1,2p || true
step "10. bob approves second signature";                                    $DG approve --all --by bob
step "11. APPLY: approved changes execute";                                  $DG remediate --apply | tail -2
step "12. Azure credentials expire: engine refuses to hallucinate deletions"; $DG inject outage-azure > /dev/null; $DG scan || true; $DG inject heal-outage-azure > /dev/null
step "13. Tamper-evident audit trail";                                       $DG audit show -n 12; $DG audit verify
step "14. Executive report";                                                 $DG report

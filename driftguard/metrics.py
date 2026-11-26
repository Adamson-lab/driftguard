from __future__ import annotations
from .model import SEV_ORDER


def prometheus(state) -> str:
    sc = state.read("last_scan.json", {"findings": [], "clouds_scanned": [], "errors": {}, "ts": ""})
    counters = state.read("counters.json", {})
    L = ["# HELP driftguard_open_findings Open drift findings by cloud and severity",
         "# TYPE driftguard_open_findings gauge"]
    clouds = sorted(set(sc.get("clouds_scanned", [])) | set(sc.get("errors", {})))
    for c in clouds:
        for sev in SEV_ORDER:
            n = sum(1 for f in sc["findings"] if f["cloud"] == c and f["severity"] == sev)
            L.append(f'driftguard_open_findings{{cloud="{c}",severity="{sev}"}} {n}')
    L += ["# HELP driftguard_cloud_visibility 1 if the cloud inventory was readable on the last scan",
          "# TYPE driftguard_cloud_visibility gauge"]
    for c in clouds:
        L.append(f'driftguard_cloud_visibility{{cloud="{c}"}} {0 if c in sc.get("errors", {}) else 1}')
    L += ["# HELP driftguard_remediations_total Remediation attempts by result", "# TYPE driftguard_remediations_total counter",
          f'driftguard_remediations_total{{result="success"}} {counters.get("remediation_success", 0)}',
          f'driftguard_remediations_total{{result="failed"}} {counters.get("remediation_failed", 0)}',
          "# HELP driftguard_scans_total Completed scans", "# TYPE driftguard_scans_total counter",
          f'driftguard_scans_total {counters.get("scans", 0)}']
    return "\n".join(L) + "\n"

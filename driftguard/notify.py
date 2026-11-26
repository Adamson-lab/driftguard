"""Optional webhook (Slack / Teams / PagerDuty Events v2 gateway / SIEM HTTP collector)."""
from __future__ import annotations
import json, os, sys, urllib.request


def send(event: str, payload: dict) -> None:
    url = os.environ.get("DRIFTGUARD_WEBHOOK")
    if not url:
        return
    body = json.dumps({"source": "driftguard", "event": event, "text": f"[driftguard] {event}", "payload": payload}).encode()
    try:
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=5).read()
    except Exception as e:  # never let a notification failure break remediation
        print(f"webhook failed: {e}", file=sys.stderr)

# SPDX-License-Identifier: MIT
"""Build the try-it site's run data from a consolidated replay log.

Reads samples/replay-log/<RUN>.json and the run's finding records, and writes
site/data/run.json: a counts-only timeline of the run plus its findings. The
output carries no tenant ID, object ID, account name, token, error body, or
query string, so it can be published outside the evidence files. The full
run report (an evidence file) is copied into the site at deploy time instead.

Usage:
    python scripts/build_site_data.py --run-id R023
    python scripts/build_site_data.py --run-id R023 --check   # fail if site/data/run.json is stale
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

REPO = Path(__file__).resolve().parent.parent
GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

SURFACES = {
    "tool_list_users": "Users",
    "tool_list_applications": "App registrations",
    "tool_list_service_principals": "Service principals",
    "tool_list_role_assignments": "Directory role assignments",
    "tool_list_oauth_grants": "OAuth consent grants",
    "tool_list_pim_eligible_roles": "PIM-eligible roles",
    "tool_list_groups": "Groups",
    "tool_list_ca_policies": "Conditional Access policies",
    "tool_dfi_health": "Defender for Identity sensors",
    "tool_dfi_health_issues": "Defender for Identity health issues",
    "tool_intune_devices": "Intune managed devices",
    "tool_purview_labels": "Purview sensitivity labels",
    "tool_signin_logs": "Sign-in logs (7 days)",
    "tool_list_security_alerts": "Security alerts",
    "tool_list_sharepoint_sites": "SharePoint sites",
    "tool_list_inbox_rules": "Inbox rules (test account)",
}


def _ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _path(url: str) -> str:
    """Endpoint path only: no query string, any GUID replaced by {id}."""
    return GUID.sub("{id}", urlparse(url).path)


def _control_index(mapping_dir: Path) -> dict:
    index = {}
    for f in sorted(mapping_dir.glob("*.json")):
        d = json.loads(f.read_text(encoding="utf-8"))
        index[d["mapping_id"]] = d["control"]
    return index


def build(run_id: str, replay_dir: Path, triage_dir: Path, mapping_dir: Path) -> dict:
    entries = json.loads((replay_dir / f"{run_id}.json").read_text(encoding="utf-8"))
    consent = next(e for e in entries if e.get("event") == "consent.granted")
    calls = [e for e in entries if e.get("kind") in ("token_event", "graph_call")]
    start = _ts(calls[0]["started_at_utc"])

    events = []
    for e in calls:
        resp = e.get("response", {})
        status = resp.get("status_code")
        item = {
            "t": int((_ts(e["started_at_utc"]) - start).total_seconds()),
            "kind": "token" if e["kind"] == "token_event" else "graph",
            "technique": (e.get("technique") or {}).get("id"),
            "outcome": e.get("outcome"),
            "status": status,
        }
        if e["kind"] == "token_event":
            item["flow"] = e["request"].get("flow")
        else:
            item["tool"] = e["tool"]
            item["surface"] = SURFACES.get(e["tool"], e["tool"])
            item["method"] = e["request"]["method"]
            item["path"] = _path(e["request"]["url"])
            item["rows"] = resp.get("row_count")
            if e.get("outcome") != "success":
                # Status only: error bodies never leave the evidence files.
                item["note"] = "documented block" if e["tool"] == "tool_list_inbox_rules" else "error"
        events.append(item)

    controls = _control_index(mapping_dir)
    findings = []
    for f in sorted(triage_dir.glob(f"*-{run_id.lower()}-*.json")):
        d = json.loads(f.read_text(encoding="utf-8"))
        control = controls.get(d.get("control_mapping_id"), {})
        findings.append({
            "technique": d["technique_id"],
            "name": d["technique_name"],
            "severity": d["severity"],
            "control": control.get("control_id"),
            "reference": control.get("reference_url"),
        })
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    findings.sort(key=lambda x: (order.get(x["severity"], 9), x["technique"]))

    end = max(_ts(e.get("completed_at_utc") or e["started_at_utc"]) for e in calls)
    return {
        "run_id": run_id,
        "date": consent["confirmed_at"][:10],
        "consent_record": (consent.get("archive") or {}).get("record_id"),
        "techniques_consented": consent["techniques"],
        "duration_seconds": int((end - start).total_seconds()),
        "events": events,
        "findings": findings,
    }


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--run-id", required=True)
    p.add_argument("--out", default=str(REPO / "site" / "data" / "run.json"))
    p.add_argument("--check", action="store_true", help="exit 1 if the output file differs")
    a = p.parse_args()
    data = build(a.run_id, REPO / "samples" / "replay-log", REPO / "samples" / "finding-triage",
                 REPO / "samples" / "finding-to-control")
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    out = Path(a.out)
    if a.check:
        current = out.read_text(encoding="utf-8") if out.exists() else ""
        if current != text:
            print(f"{out} is stale; run scripts/build_site_data.py --run-id {a.run_id}", file=sys.stderr)
            return 1
        print(f"{out} is current")
        return 0
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {out}: run {a.run_id}, {len(data['events'])} events, {len(data['findings'])} findings")
    return 0


if __name__ == "__main__":
    sys.exit(main())

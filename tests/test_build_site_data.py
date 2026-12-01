# SPDX-License-Identifier: MIT
"""The try-it site publishes counts only: no tenant, account, or object identifiers."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

import build_site_data  # noqa: E402

GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
SITE = REPO / "site"


def _replay(tmp: Path) -> Path:
    tenant = "c0ffee00-0000-4000-8000-000000000001"
    entries = [
        {"event": "consent.granted", "run_id": "R900", "tenant_id": tenant, "techniques": ["T1087.004"],
         "confirmed_at": "2026-11-30T14:00:00Z", "archive": {"record_id": "roe-selftest-r900-001"}},
        {"kind": "token_event", "actor_upn": "meganb@lab.example", "started_at_utc": "2026-11-30T14:00:05Z",
         "completed_at_utc": "2026-11-30T14:00:06Z",
         "request": {"method": "POST", "url": f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token", "flow": "ropc"},
         "response": {"status_code": 200}, "outcome": "success", "technique": {"id": "T1078.004"}},
        {"kind": "graph_call", "tool": "tool_list_users", "actor_upn": "meganb@lab.example",
         "started_at_utc": "2026-11-30T14:00:10Z", "completed_at_utc": "2026-11-30T14:00:11Z",
         "request": {"method": "GET", "url": "https://graph.microsoft.com/v1.0/users?$select=id,userPrincipalName"},
         "response": {"status_code": 200, "row_count": 10}, "outcome": "success", "technique": {"id": "T1087.004"}},
        {"kind": "graph_call", "tool": "tool_list_inbox_rules", "actor_upn": "meganb@lab.example",
         "started_at_utc": "2026-11-30T14:00:20Z", "completed_at_utc": "2026-11-30T14:00:21Z",
         "request": {"method": "GET", "url": "https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messageRules"},
         "response": {"status_code": 404, "row_count": 0}, "outcome": "error",
         "error": {"message": "HTTP 404: mailbox meganb@lab.example not enabled"}, "technique": {"id": "T1114.002"}},
    ]
    d = tmp / "replay"
    d.mkdir()
    (d / "R900.json").write_text(json.dumps(entries), encoding="utf-8")
    return d


def test_build_keeps_counts_and_drops_identifiers(tmp_path):
    triage = tmp_path / "triage"
    triage.mkdir()
    mapping = tmp_path / "mapping"
    mapping.mkdir()
    (mapping / "m.json").write_text(json.dumps({"mapping_id": "m1", "control": {"control_id": "CA-X", "reference_url": "https://learn.microsoft.com/x"}}), encoding="utf-8")
    (triage / "t1087-004-r900-x-001.json").write_text(json.dumps(
        {"technique_id": "T1087.004", "technique_name": "Account Discovery", "severity": "medium", "control_mapping_id": "m1"}), encoding="utf-8")

    data = build_site_data.build("R900", _replay(tmp_path), triage, mapping)
    text = json.dumps(data)

    assert not GUID.search(text)
    assert not EMAIL.search(text)
    assert "$select" not in text
    assert data["consent_record"] == "roe-selftest-r900-001"
    graph = [e for e in data["events"] if e["kind"] == "graph"]
    assert graph[0]["path"] == "/v1.0/users" and graph[0]["rows"] == 10
    assert graph[1]["status"] == 404 and graph[1]["note"] == "documented block"
    assert "error" not in graph[1] and "not enabled" not in text  # the error body never leaves
    assert data["findings"] == [{"technique": "T1087.004", "name": "Account Discovery", "severity": "medium",
                                 "control": "CA-X", "reference": "https://learn.microsoft.com/x"}]


def test_committed_site_files_carry_no_identifiers():
    # The report is copied in at deploy time and is not in the tree; everything committed
    # under site/ must be free of GUIDs and email addresses.
    for path in SITE.rglob("*"):
        if (SITE / "report") in path.parents:
            continue  # gitignored; the deploy step copies the evidence report here
        if path.is_file() and path.suffix in {".html", ".js", ".json", ".css"}:
            text = path.read_text(encoding="utf-8")
            assert not GUID.search(text), path
            assert not EMAIL.search(text), path


def test_committed_run_json_matches_its_replay_log():
    run = json.loads((SITE / "data" / "run.json").read_text(encoding="utf-8"))
    rebuilt = build_site_data.build(run["run_id"], REPO / "samples" / "replay-log",
                                    REPO / "samples" / "finding-triage", REPO / "samples" / "finding-to-control")
    assert run == rebuilt

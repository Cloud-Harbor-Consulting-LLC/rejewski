# SPDX-License-Identifier: MIT
"""Tests for scripts/tool_dfi_health_issues.py (Tool 16, T1518.001, C023).

Offline: the Graph HTTP layer (requests.get) and identity.acquire_token are
mocked. The privacy tests matter most: no domain, host, or issue ID from the
response may reach the evidence JSON or the replay log.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlparse

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import identity  # noqa: E402
import tool_dfi_health_issues as tool  # noqa: E402
from jsonschema import Draft202012Validator, FormatChecker  # noqa: E402
from lab_values import LAB_TENANT_ID  # noqa: E402
from replay_log import _load_schema  # noqa: E402

_VALIDATOR = Draft202012Validator(_load_schema(), format_checker=FormatChecker())
AUDITING = "Directory Services Object Auditing isn't configured as required"


class FakeResp:
    def __init__(self, status_code: int, body: dict, headers: dict | None = None):
        self.status_code = status_code
        self._body = body
        self.headers = headers or {}
        self.text = json.dumps(body)

    def json(self) -> dict:
        return self._body


def _issue(idx: int, **overrides) -> dict:
    base = {
        "id": f"issue-guid-{idx}",
        "displayName": AUDITING,
        "healthIssueType": "Global",
        "issueTypeId": "1031",
        "severity": "medium",
        "status": "open",
        "domainNames": ["corp.lab.example"],
        "sensorDNSNames": [f"SRVDC{idx}.corp.lab.example"],
    }
    base.update(overrides)
    return base


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys):
    monkeypatch.setenv("AZURE_TENANT_ID", LAB_TENANT_ID)
    monkeypatch.setenv("FOCI_CLIENT_ID", identity.DEFAULT_CLIENT_ID)
    monkeypatch.setenv("COMPROMISED_USER_UPN", "meganb@lab.example")
    monkeypatch.delenv("COMPROMISED_USER_PASSWORD", raising=False)

    def _go(responses, *extra):
        monkeypatch.setattr(sys, "argv", ["tool", "--replay-log-dir", str(tmp_path), "--run-id", "HI-TEST", *extra])
        with mock.patch("identity.acquire_token", return_value={"access_token": "AT_test"}), \
                mock.patch("requests.get", side_effect=responses) as get, mock.patch("time.sleep"):
            rc = tool.main()
        entries = [json.loads(p.read_text(encoding="utf-8")) for p in tmp_path.glob("*.json")]
        cap = capsys.readouterr()
        return rc, json.loads(cap.out), entries, get, cap.err

    return _go


def test_success_counts_and_valid_entry(run):
    issues = [
        _issue(1),
        _issue(2),
        _issue(3, displayName="Sensor stopped communicating", issueTypeId="1011", severity="high",
               healthIssueType="Sensor"),
    ]
    rc, out, entries, _, _ = run([FakeResp(200, {"value": issues})])
    assert rc == 0
    assert out["issue_count"] == 3
    assert out["severity_breakdown"] == {"high": 1, "medium": 2}
    assert out["scope_breakdown"] == {"global": 2, "sensor": 1}
    assert (out["sensors_affected"], out["domains_affected"]) == (3, 1)
    assert [(t["title"], t["issue_count"], t["sensors_affected"]) for t in out["issue_types"]] == [
        ("Sensor stopped communicating", 1, 1), (AUDITING, 2, 2)]
    (entry,) = entries
    assert entry["technique"]["id"] == "T1518.001"
    assert entry["request"]["method"] == "GET"
    assert entry["response"]["row_count"] == 3
    assert not list(_VALIDATOR.iter_errors(entry))


def test_no_names_or_ids_reach_the_evidence(run):
    issues = [
        _issue(1, displayName="Sensor SRVDC1 stopped communicating"),
        _issue(2, displayName="Auditing is off on SRVDC2.corp.lab.example"),
        # a name in the title that the issue's own lists do not carry
        _issue(3, displayName="No traffic from adfs01.other.example", sensorDNSNames=[], domainNames=None),
    ]
    rc, out, entries, _, _ = run([FakeResp(200, {"value": issues})])
    assert rc == 0
    text = (json.dumps({k: v for k, v in out.items() if k != "actor_upn"}) + json.dumps(
        [{k: v for k, v in e.items() if k != "actor"} for e in entries])).lower()
    for leaked in ("srvdc", "corp.lab", "adfs01", "other.example", "issue-guid"):
        assert leaked not in text, leaked
    assert "Sensor <name> stopped communicating" in [t["title"] for t in out["issue_types"]]


def test_requests_open_issues_and_no_free_text_fields(run):
    _, _, _, get, _ = run([FakeResp(200, {"value": []})])
    query = parse_qs(urlparse(get.call_args.args[0]).query)
    assert "+" not in get.call_args.args[0]  # spaces go out as %20
    assert query["$filter"] == ["Status eq 'open'"]
    selected = query["$select"][0].split(",")
    assert not {"description", "recommendations", "additionalInformation",
                "recommendedActionCommands"} & set(selected)


def test_include_closed_drops_the_filter(run):
    _, out, _, get, _ = run([FakeResp(200, {"value": []})], "--include-closed")
    assert "$filter" not in get.call_args.args[0]
    assert out["open_only"] is False


def test_empty_is_not_an_error(run):
    rc, out, entries, _, err = run([FakeResp(200, {"value": []})])
    assert rc == 0 and out["issue_count"] == 0
    assert entries[0]["outcome"] == "success"
    assert "No DfI health issues found" in err


def test_follows_next_link_and_stops_at_row_cap(run):
    page1 = {"value": [_issue(1), _issue(2)], "@odata.nextLink": "https://graph.microsoft.com/v1.0/next"}
    rc, out, entries, get, _ = run([FakeResp(200, page1), FakeResp(200, {"value": [_issue(3), _issue(4)]})],
                                   "--row-cap", "3")
    assert rc == 0 and get.call_count == 2
    assert out["row_count"] == 3 and out["row_cap_hit"] is True
    assert entries[0]["outcome"] == "row_cap_hit"


def test_repeated_401_records_status_and_the_retry(run):
    denied = FakeResp(401, {"error": {"code": "UnknownError"}})
    rc, out, entries, get, _ = run([denied, denied])
    assert rc == 1 and get.call_count == 2
    assert entries[0]["response"]["status_code"] == 401
    assert entries[0]["error"]["status_code"] == 401
    assert entries[0]["response"]["retry_count"] == 1
    assert "issue_types" not in out


def test_no_emit_writes_nothing(run):
    rc, out, entries, _, _ = run([FakeResp(200, {"value": [_issue(1)]})], "--no-emit")
    assert rc == 0 and entries == [] and out["replay_log_entry"] is None

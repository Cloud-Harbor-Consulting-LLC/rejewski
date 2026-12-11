# SPDX-License-Identifier: MIT
"""Failed Graph calls record their real HTTP status in the replay log.

Before the fix, graph_get raised a plain RuntimeError, so a 403 or 404 was
recorded as response.status_code 0 with an empty error.status_code; the real
status survived only inside the message text. Covers every tool's graph_get and
one tool's full error path end to end.
"""

from __future__ import annotations

import glob
import importlib
import json
import sys
from pathlib import Path
from unittest import mock

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import identity  # noqa: E402
from graph_http import GraphHTTPError, status_of  # noqa: E402
from jsonschema import Draft202012Validator, FormatChecker  # noqa: E402
from lab_values import LAB_TENANT_ID  # noqa: E402
from replay_log import _load_schema  # noqa: E402

TOOLS = sorted(Path(p).stem for p in glob.glob(str(REPO_ROOT / "scripts" / "tool_*.py")))
_VALIDATOR = Draft202012Validator(_load_schema(), format_checker=FormatChecker())


class FakeResp:
    def __init__(self, status_code: int, body: dict, headers: dict | None = None):
        self.status_code = status_code
        self._body = body
        self.headers = headers or {}
        self.text = json.dumps(body)

    def json(self) -> dict:
        return self._body


def test_all_15_tools_covered():
    assert len(TOOLS) == 15


@pytest.mark.parametrize("tool_name", TOOLS)
def test_graph_get_raises_with_status(tool_name):
    tool = importlib.import_module(tool_name)
    forbidden = FakeResp(403, {"error": {"code": "Authorization_RequestDenied"}})
    with mock.patch("requests.get", return_value=forbidden):
        with pytest.raises(GraphHTTPError) as info:
            tool.graph_get("https://graph.microsoft.com/v1.0/x", "AT_test", lambda: "AT_test")
    assert info.value.status_code == 403
    assert isinstance(info.value, RuntimeError)  # existing except blocks still catch it


def test_status_of_network_error_is_zero():
    assert status_of(requests.ConnectionError("connect timeout")) == 0
    assert status_of(GraphHTTPError(404, "x")) == 404


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AZURE_TENANT_ID", LAB_TENANT_ID)
    monkeypatch.setenv("FOCI_CLIENT_ID", identity.DEFAULT_CLIENT_ID)
    monkeypatch.setenv("COMPROMISED_USER_UPN", "meganb@lab.example")
    monkeypatch.delenv("COMPROMISED_USER_PASSWORD", raising=False)


def _run_inbox(monkeypatch, tmp_path, get_side_effect):
    import tool_list_inbox_rules as tool

    replay_dir = tmp_path / "replay-logs"
    replay_dir.mkdir()
    monkeypatch.setattr(sys, "argv", ["tool_list_inbox_rules.py", "--replay-log-dir", str(replay_dir),
                                      "--run-id", "STATUS-TEST"])
    with mock.patch("identity.acquire_token", return_value={"access_token": "AT_test"}), \
            mock.patch("requests.get", side_effect=get_side_effect), mock.patch("time.sleep"):
        rc = tool.main()
    entries = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(replay_dir.glob("*.json"))]
    return rc, [e for e in entries if e.get("kind") == "graph_call"][0]


def test_404_recorded_as_404(monkeypatch, env, tmp_path):
    body = {"error": {"code": "MailboxNotEnabledForRESTAPI"}}
    rc, entry = _run_inbox(monkeypatch, tmp_path, [FakeResp(404, body)])
    assert rc == 1
    assert entry["outcome"] == "error"
    assert entry["response"]["status_code"] == 404
    assert entry["error"]["status_code"] == 404
    assert not list(_VALIDATOR.iter_errors(entry))


def test_exhausted_429_recorded_as_429(monkeypatch, env, tmp_path):
    throttled = FakeResp(429, {"error": "throttled"}, headers={"Retry-After": "0"})
    rc, entry = _run_inbox(monkeypatch, tmp_path, [throttled, throttled, throttled])
    assert entry["outcome"] == "error"
    assert entry["response"]["status_code"] == 429


def test_network_error_stays_zero(monkeypatch, env, tmp_path):
    rc, entry = _run_inbox(monkeypatch, tmp_path, requests.ConnectionError("connect timeout"))
    assert entry["outcome"] == "error"
    assert entry["response"]["status_code"] == 0

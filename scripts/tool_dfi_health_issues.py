#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Rejewski Tool 16 — dfi_health_issues (C023)
ATT&CK T1518.001 Software Discovery: Security Software Discovery

Reads the open Microsoft Defender for Identity (DfI) health issues via Microsoft
Graph GET /security/identities/healthIssues (namespace microsoft.graph.security).
Tool 7 (tool_dfi_health) reads the sensor fleet and a count of open issues per
sensor; this tool reads what the issues are. A health issue names a gap in
on-premises Active Directory monitoring, such as directory object auditing that
is not configured, so the list tells an adversary which detections are degraded.

Names never leave the response. Each issue object carries domain names, sensor
DNS names, and free text that can repeat them. The tool requests only the fields
it needs, reports categories and counts, and removes any domain or host name
from an issue title before it is written (see _safe_title).

Token acquisition, silent reuse, and CAE/CP1 handling are owned by ADR 0005's
encrypted PersistedTokenCache helper. No tenant-side app registration is created
in the target tenant (ADR 0001 §1, guardrail G-3). The borrowed first-party
client defaults to Microsoft Graph Command Line Tools (14d82eec) per ADR 0004.

Every emitted invocation writes a replay-log entry with kind="graph_call". No
open issues is a valid result, not an error: row_count is 0.

REQUIRED PRIVILEGE:
    Microsoft Graph documents SecurityIdentitiesHealth.Read.All as the least
    privileged delegated permission for this endpoint. It is a different
    permission from the sensor list's SecurityIdentitiesSensors.Read.All and
    needs its own admin consent on the borrowed client. In the lab, an account
    whose only assigned directory role was Security Reader could read it (R028).

Required environment variables:
    AZURE_TENANT_ID            Target tenant ID (your lab or consented tenant GUID)
    FOCI_CLIENT_ID             Borrowed first-party client (default: 14d82eec-...)
    COMPROMISED_USER_UPN       Seed user UPN (e.g. meganb@<lab-domain>)
    COMPROMISED_USER_PASSWORD  Seed user password (cache-miss fallback only)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urlencode

import requests
from dotenv import load_dotenv

import identity
from graph_http import GraphHTTPError, status_of
from replay_log import (
    ReplayLogEntry,
    make_error,
    redact_tenant_id,
    utc_now_iso,
    write_entry,
)

GRAPH_BASE = "https://graph.microsoft.com/v1.0"
GRAPH_SCOPE = ["https://graph.microsoft.com/.default"]
ENDPOINT_PATH = "/security/identities/healthIssues"
GRAPH_ENDPOINT = f"{GRAPH_BASE}{ENDPOINT_PATH}"
# description, recommendations and additionalInformation are never requested: they
# are free text that can carry host, domain and account names.
SELECT_FIELDS = (
    "id",
    "displayName",
    "healthIssueType",
    "issueTypeId",
    "severity",
    "status",
    "domainNames",
    "sensorDNSNames",
)
OPEN_FILTER = "Status eq 'open'"
DEFAULT_TOP = 100
DEFAULT_ROW_CAP = 1000
MAX_RETRIES = 3
USER_AGENT = (
    "rejewski-tool-dfi-health-issues/0.1 "
    "(+https://github.com/Cloud-Harbor-Consulting-LLC/rejewski)"
)
REQ_TIMEOUT = (5, 30)
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REPLAY_LOG_DIR = REPO_ROOT / "replay-logs"
TECHNIQUE_ID = "T1518.001"
TECHNIQUE_NAME = "Software Discovery: Security Software Discovery"
TOOL_NAME = "tool_dfi_health_issues"
ERROR_TYPE_URN = "urn:rejewski:error:tool-invocation-failed"

REDACTED = "<name>"
# Any dotted host or domain name (dc01.corp.example), as a backstop for names the
# issue's own domainNames / sensorDNSNames lists do not carry.
_DOTTED_NAME = re.compile(r"\b[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+\b")


def graph_get(
    url: str,
    token: str,
    token_getter: Callable[[], str],
    stats: dict[str, int] | None = None,
) -> tuple[dict[str, Any], str, int]:
    """GET with Retry-After on 429/5xx (max 3) and one 401 cache-backed recovery.

    Retries are counted in stats as they happen, so a call that fails after
    retrying still records how many it made. Returns (json_body, current_token,
    http_status).
    """
    stats = stats if stats is not None else {"retry_count": 0}
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    attempted_refresh = False
    for attempt in range(1, MAX_RETRIES + 1):
        resp = requests.get(url, headers=headers, timeout=REQ_TIMEOUT)
        if resp.status_code == 200:
            return resp.json(), token, 200
        if resp.status_code == 401 and not attempted_refresh:
            token = token_getter()
            headers["Authorization"] = f"Bearer {token}"
            attempted_refresh = True
            stats["retry_count"] += 1
            continue
        if resp.status_code == 429 or 500 <= resp.status_code < 600:
            if attempt < MAX_RETRIES:
                time.sleep(int(resp.headers.get("Retry-After", "2")))
                stats["retry_count"] += 1
                continue
        raise GraphHTTPError(
            resp.status_code,
            f"{url} -> HTTP {resp.status_code}: {resp.text[:400]}",
        )
    raise RuntimeError(f"{url} -> exhausted {MAX_RETRIES} retries")


def build_url(page_size: int, include_closed: bool) -> str:
    """The first-page URL. Open issues only, unless include_closed."""
    query = {"$top": page_size, "$select": ",".join(SELECT_FIELDS)}
    if not include_closed:
        query["$filter"] = OPEN_FILTER
    return f"{GRAPH_ENDPOINT}?{urlencode(query, safe='$,', quote_via=quote)}"


def list_health_issues(
    url: str | None,
    token: str,
    token_getter: Callable[[], str],
    row_cap: int,
    stats: dict[str, int],
) -> list[dict[str, Any]]:
    """Page through healthIssues until exhausted or the G-9 row cap is hit."""
    issues: list[dict[str, Any]] = []
    while url and len(issues) < row_cap:
        body, token, status_code = graph_get(url, token, token_getter, stats)
        stats["page_count"] += 1
        stats["last_status"] = status_code
        issues.extend(body.get("value", [])[: row_cap - len(issues)])
        url = body.get("@odata.nextLink")
    return issues


def _names(issue: dict[str, Any]) -> set[str]:
    """Every domain and sensor name on the issue, with each sensor's short host name."""
    names: set[str] = set()
    for name in (issue.get("domainNames") or []) + (issue.get("sensorDNSNames") or []):
        if name:
            names.add(name)
            names.add(name.split(".")[0])
    return names


def _safe_title(issue: dict[str, Any]) -> str:
    """The issue title with every domain and host name removed."""
    title = issue.get("displayName") or "unknown"
    for name in sorted(_names(issue), key=len, reverse=True):
        title = re.sub(rf"(?<![\w-]){re.escape(name)}(?![\w-])", REDACTED, title, flags=re.IGNORECASE)
    return _DOTTED_NAME.sub(REDACTED, title)


def summarize(issues: list[dict[str, Any]]) -> dict[str, Any]:
    """Categories and counts for the evidence JSON. Carries no names or issue IDs."""

    def _count_by(key: str) -> dict[str, int]:
        out: dict[str, int] = {}
        for issue in issues:
            # Graph returns enum values in mixed case ("Global" / "global").
            value = str(issue.get(key) or "unknown").lower()
            out[value] = out.get(value, 0) + 1
        return dict(sorted(out.items()))

    types: dict[tuple[str, str, str], dict[str, Any]] = {}
    sensors_by_type: dict[tuple[str, str, str], set[str]] = {}
    all_sensors: set[str] = set()
    all_domains: set[str] = set()
    for issue in issues:
        severity = str(issue.get("severity") or "unknown").lower()
        key = (str(issue.get("issueTypeId") or "unknown"), _safe_title(issue), severity)
        sensors = {s.lower() for s in (issue.get("sensorDNSNames") or []) if s}
        all_sensors |= sensors
        all_domains |= {d.lower() for d in (issue.get("domainNames") or []) if d}
        row = types.setdefault(
            key, {"issue_type_id": key[0], "title": key[1], "severity": severity, "issue_count": 0}
        )
        row["issue_count"] += 1
        sensors_by_type.setdefault(key, set()).update(sensors)
    for key, row in types.items():
        row["sensors_affected"] = len(sensors_by_type[key])
    order = {"high": 0, "medium": 1, "low": 2}
    return {
        "issue_count": len(issues),
        "severity_breakdown": _count_by("severity"),
        "status_breakdown": _count_by("status"),
        "scope_breakdown": _count_by("healthIssueType"),
        "sensors_affected": len(all_sensors),
        "domains_affected": len(all_domains),
        "issue_types": sorted(
            types.values(),
            key=lambda r: (order.get(r["severity"], 9), -r["issue_count"], r["title"]),
        ),
    }


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Rejewski Tool 16 - T1518.001 Security Software Discovery (DfI health issues)"
    )
    p.add_argument("--page-size", type=int, default=DEFAULT_TOP, help="$top page size (default: 100)")
    p.add_argument("--row-cap", type=int, default=DEFAULT_ROW_CAP, help="G-9 enumeration row cap")
    p.add_argument(
        "--include-closed",
        action="store_true",
        help="read closed and suppressed issues too (default: open issues only)",
    )
    p.add_argument("--output", help="optional path to write evidence JSON summary (default: stdout)")
    p.add_argument(
        "--replay-log-dir",
        default=str(DEFAULT_REPLAY_LOG_DIR),
        help=(
            "directory for the replay-log entry "
            "(default: replay-logs/ - gitignored; "
            "use samples/replay-log for canonical runs)"
        ),
    )
    p.add_argument(
        "--emit",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "write the replay-log entry for this run (default: on, honoring the "
            "G-5 evidence-capture rule). Pass --no-emit for a local dry run that "
            "performs the Graph read but writes no entry."
        ),
    )
    p.add_argument(
        "--run-id",
        default=None,
        help="run binding key (e.g. R008); propagated to replay-log entry",
    )
    return p.parse_args()


def main() -> int:
    load_dotenv()
    tenant_id = os.environ["AZURE_TENANT_ID"]
    client_id = os.environ.get("FOCI_CLIENT_ID", identity.DEFAULT_CLIENT_ID)
    upn = os.environ["COMPROMISED_USER_UPN"]
    password = os.environ.get("COMPROMISED_USER_PASSWORD")

    args = parse_args()
    replay_log_dir = Path(args.replay_log_dir)

    def token_getter() -> str:
        result = identity.acquire_token(
            actor_upn=upn,
            tenant_id=tenant_id,
            client_id=client_id,
            scopes=GRAPH_SCOPE,
            password=password,
            replay_log_dir=replay_log_dir,
            run_id=args.run_id,
            technique_id=TECHNIQUE_ID,
        )
        return result["access_token"]

    started_at = utc_now_iso()
    initial_url = build_url(args.page_size, args.include_closed)
    request_obj: dict[str, Any] = {
        "method": "GET",
        "url": initial_url,
        "headers": {"User-Agent": USER_AGENT, "Content-Type": "application/json"},
    }

    stats: dict[str, int] = {"page_count": 0, "retry_count": 0, "last_status": 0}
    issues: list[dict[str, Any]] = []
    error_block: dict[str, Any] | None = None
    outcome: str

    try:
        token = token_getter()
        issues = list_health_issues(initial_url, token, token_getter, args.row_cap, stats)
        outcome = "row_cap_hit" if len(issues) >= args.row_cap else "success"
    except (RuntimeError, requests.RequestException) as exc:
        stats["last_status"] = status_of(exc)
        outcome = "error"
        error_block = make_error(
            type_=ERROR_TYPE_URN,
            message=str(exc),
            status_code=stats["last_status"] or None,
        )

    completed_at = utc_now_iso()

    if outcome != "error" and not issues:
        print("No DfI health issues found", file=sys.stderr)

    row_cap_hit = len(issues) >= args.row_cap
    response_obj: dict[str, Any] = {
        "status_code": stats["last_status"],
        "page_count": stats["page_count"],
        "row_count": len(issues),
        "row_cap": args.row_cap,
        "row_cap_hit": row_cap_hit,
        "retry_count": stats["retry_count"],
    }

    replay_path: Path | None = None
    if args.emit:
        replay_path = write_entry(
            ReplayLogEntry(
                kind="graph_call",
                tool=TOOL_NAME,
                technique_id=TECHNIQUE_ID,
                technique_name=TECHNIQUE_NAME,
                tenant_id=tenant_id,
                borrowed_client_id=client_id,
                actor_upn=upn,
                started_at_utc=started_at,
                completed_at_utc=completed_at,
                request=request_obj,
                response=response_obj,
                outcome=outcome,
                error=error_block,
                run_id=args.run_id,
            ),
            log_dir=replay_log_dir,
        )

    evidence: dict[str, Any] = {
        "tool": TOOL_NAME,
        "technique": TECHNIQUE_ID,
        "tenant_id": redact_tenant_id(tenant_id),
        "borrowed_client_id": client_id,
        "actor_upn": upn,
        "started_at_utc": started_at,
        "completed_at_utc": completed_at,
        "endpoint": ENDPOINT_PATH,
        "open_only": not args.include_closed,
        "page_size": args.page_size,
        "row_cap": args.row_cap,
        "row_count": len(issues),
        "row_cap_hit": row_cap_hit,
        "page_count": stats["page_count"],
        "retry_count": stats["retry_count"],
        "outcome": outcome,
        "replay_log_entry": str(replay_path) if replay_path else None,
    }
    if outcome != "error":
        evidence.update(summarize(issues))
    if error_block is not None:
        evidence["error"] = error_block

    if args.output:
        os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump(evidence, fh, indent=2)
    else:
        json.dump(evidence, sys.stdout, indent=2)
        sys.stdout.write("\n")
        sys.stdout.flush()

    return 0 if outcome in {"success", "row_cap_hit"} else 1


if __name__ == "__main__":
    sys.exit(main())

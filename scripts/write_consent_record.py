#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Rejewski — write_consent_record (ROE consent record v2, S5 W18)

Reusable successor to the one-off scripts/write_consent_r0NN.py helpers. Emits a durable
long-term-archive consent record conforming to schemas/roe-consent/v2.json, for either a
self-test run (a tenant the operator owns) or a third-party assessment.

Backward compatibility (additive, non-breaking):
  - v2 is a strict superset of the v1 replay-log-embedded shape (schemas/roe-consent/v1.json).
  - `v1_core(record)` extracts exactly the 9 v1 fields, so the same consent can still seed a
    run's replay log as its first entry, unchanged. The committed R010-R013 evidence stays v1
    and is never rewritten by this script.

Read-only / offline: builds and writes local JSON. No Microsoft Graph calls. G-1 is unchanged
by this script — a v2 record for a third-party engagement is an authorization artifact only;
the record it writes is what G-1 checks before a run may target a tenant (scripts/roe_gate.py, ADR 0008).

Operator values come from arguments or, when an argument is omitted, from environment
variables (the same .env the tools read): AZURE_TENANT_ID (--tenant-id),
REJEWSKI_OPERATOR_OBJECT_ID (--operator-object-id), REJEWSKI_OPERATOR_NAME
(--signed-by-provider), and REJEWSKI_OPERATOR_EMAIL (--counterparty-contact-email for a
self-test).

CLI:
    python scripts/write_consent_record.py --engagement-type self_test \
        --run-id R011 --techniques T1087.004 T1526 --output out/roe-selftest.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parent.parent

# The 9 fields of the v1 replay-log-embedded consent shape (schemas/roe-consent/v1.json).
V1_CORE_FIELDS = (
    "event",
    "run_id",
    "tenant_id",
    "operator_object_id",
    "techniques",
    "expected_duration_seconds",
    "prompt_emitted_at",
    "confirmed_at",
    "confirmation_latency_seconds",
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def v1_core(record: dict) -> dict:
    """Extract the v1 replay-log-embedded core from a v2 record (for seeding a replay log)."""
    return {k: record[k] for k in V1_CORE_FIELDS if k in record}


def build_consent_record(
    *,
    engagement_type: str,
    run_id: str,
    techniques: list[str],
    operator_object_id: str,
    engagement_name: str,
    mvp_pillar: str,
    status: str,
    scope_surface: list[str],
    scope_summary: str,
    signed_by_provider: str,
    signature_method: str,
    signed_date: str,
    effective_date: str,
    expiry_date: str,
    evidence_ref: str,
    storage_location: str,
    record_id: str,
    event: str = "consent.granted",
    expected_duration_seconds: int = 1800,
    confirmation_latency_seconds: int = 3,
    # third-party-only:
    tenant_id: Optional[str] = None,
    counterparty_org: Optional[str] = None,
    counterparty_contact_name: Optional[str] = None,
    counterparty_contact_email: Optional[str] = None,
    signed_by_counterparty: Optional[str] = None,
    prompt_emitted_at: Optional[str] = None,
    confirmed_at: Optional[str] = None,
    created_utc: Optional[str] = None,
    write_techniques: Optional[list[str]] = None,
) -> dict:
    """Build a v2 consent record, or a v3 record when write_techniques is given.

    v3 (schemas/roe-consent/v3.json, backlog C015) adds scope.write_acknowledged and
    scope.write_techniques. Every write technique must also be in techniques; a
    non-empty list sets write_acknowledged true, an empty list records an explicit
    read-only v3 record.

    For engagement_type == 'self_test' the counterparty block is auto-populated with an explicit
    self-test marker (never blank/null, per AC4); tenant_id and counterparty_contact_email are required.
    For 'third_party_assessment' the counterparty fields and tenant_id are required.
    """
    is_self_test = engagement_type == "self_test"
    prompt_emitted_at = prompt_emitted_at or _now_iso()
    confirmed_at = confirmed_at or _now_iso()

    if is_self_test:
        missing = [
            n for n, v in {
                "tenant_id": tenant_id,
                "counterparty_contact_email": counterparty_contact_email,
            }.items() if not v
        ]
        if missing:
            raise ValueError("self_test requires: " + ", ".join(missing))
        counterparty = {
            "is_self_test": True,
            "org": counterparty_org or f"{signed_by_provider} (self-test)",
            "contact_name": counterparty_contact_name or signed_by_provider,
            "contact_email": counterparty_contact_email,
        }
        signed_by_counterparty = signed_by_counterparty or f"{signed_by_provider}, self-authorized"
    else:
        missing = [
            n for n, v in {
                "tenant_id": tenant_id,
                "counterparty_org": counterparty_org,
                "counterparty_contact_name": counterparty_contact_name,
                "counterparty_contact_email": counterparty_contact_email,
                "signed_by_counterparty": signed_by_counterparty,
            }.items() if not v
        ]
        if missing:
            raise ValueError(
                "third_party_assessment requires: " + ", ".join(missing)
            )
        counterparty = {
            "is_self_test": False,
            "org": counterparty_org,
            "contact_name": counterparty_contact_name,
            "contact_email": counterparty_contact_email,
        }

    scope: dict = {
        "surface": scope_surface,
        "summary": scope_summary,
    }
    schema_version = "2"
    if write_techniques is not None:
        not_consented = [t for t in write_techniques if t not in techniques]
        if not_consented:
            raise ValueError(
                "--write-techniques must be a subset of --techniques; not in --techniques: "
                + ", ".join(not_consented)
            )
        schema_version = "3"
        scope["write_acknowledged"] = bool(write_techniques)
        scope["write_techniques"] = list(dict.fromkeys(write_techniques))

    return {
        "schema_version": schema_version,
        "event": event,
        "run_id": run_id,
        "tenant_id": tenant_id,
        "operator_object_id": operator_object_id,
        "techniques": techniques,
        "expected_duration_seconds": expected_duration_seconds,
        "prompt_emitted_at": prompt_emitted_at,
        "confirmed_at": confirmed_at,
        "confirmation_latency_seconds": confirmation_latency_seconds,
        "engagement": {
            "name": engagement_name,
            "type": engagement_type,
            "mvp_pillar": mvp_pillar,
            "status": status,
        },
        "counterparty": counterparty,
        "scope": scope,
        "authorization": {
            "signed_by_provider": signed_by_provider,
            "signed_by_counterparty": signed_by_counterparty,
            "signature_method": signature_method,
            "signed_date": signed_date,
            "effective_date": effective_date,
            "expiry_date": expiry_date,
            "evidence_ref": evidence_ref,
        },
        "archive": {
            "record_id": record_id,
            "storage_location": storage_location,
            "created_utc": created_utc or _now_iso(),
        },
    }


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    load_dotenv()
    p = argparse.ArgumentParser(
        prog="write_consent_record.py",
        description="Emit a v2 ROE consent record (durable long-term archive).",
    )
    p.add_argument("--engagement-type", required=True, choices=["self_test", "third_party_assessment"])
    p.add_argument("--run-id", required=True)
    p.add_argument("--techniques", nargs="+", required=True, help="ATT&CK technique IDs, e.g. T1087.004 T1526.")
    p.add_argument("--operator-object-id", default=os.environ.get("REJEWSKI_OPERATOR_OBJECT_ID"),
                   help="Entra object id of the operator (default: $REJEWSKI_OPERATOR_OBJECT_ID).")
    p.add_argument("--engagement-name", required=True)
    p.add_argument("--mvp-pillar", default="Unassigned")
    p.add_argument("--status", default="draft", choices=["draft", "active", "completed", "expired", "revoked"])
    p.add_argument("--scope-surface", nargs="+", required=True)
    p.add_argument("--scope-summary", required=True)
    p.add_argument("--signed-by-provider", default=os.environ.get("REJEWSKI_OPERATOR_NAME"),
                   help="Operator name and organization (default: $REJEWSKI_OPERATOR_NAME).")
    p.add_argument("--signature-method", default="self_test_attestation")
    p.add_argument("--signed-date", required=True, help="YYYY-MM-DD")
    p.add_argument("--effective-date", required=True, help="YYYY-MM-DD")
    p.add_argument("--expiry-date", required=True, help="YYYY-MM-DD")
    p.add_argument("--evidence-ref", default="docs/roe-consent-flow.md")
    p.add_argument("--storage-location", default="Operator ROE consent archive")
    p.add_argument("--record-id", required=True, help="Durable record id, e.g. roe-selftest-r011-001.")
    # third-party
    p.add_argument("--tenant-id", default=os.environ.get("AZURE_TENANT_ID"),
                   help="Target tenant GUID (default: $AZURE_TENANT_ID).")
    p.add_argument("--counterparty-org")
    p.add_argument("--counterparty-contact-name")
    p.add_argument("--counterparty-contact-email",
                   help="Contact email (self-test default: $REJEWSKI_OPERATOR_EMAIL).")
    p.add_argument("--signed-by-counterparty")
    p.add_argument("--write-techniques", nargs="*", default=None,
                   help="Techniques allowed to change the tenant (v3 record, C015). Each must also be "
                        "in --techniques. Pass the flag with no values for an explicit read-only v3 record.")
    p.add_argument("--output", required=True, help="Path to write the record JSON.")
    p.add_argument("--emit-v1-core", action="store_true",
                   help="Also write the v1 replay-log-embedded core next to --output (.v1-core.json).")
    args = p.parse_args(argv)
    if args.engagement_type == "self_test" and not args.counterparty_contact_email:
        args.counterparty_contact_email = os.environ.get("REJEWSKI_OPERATOR_EMAIL")
    for name, env in (("operator_object_id", "REJEWSKI_OPERATOR_OBJECT_ID"),
                      ("signed_by_provider", "REJEWSKI_OPERATOR_NAME")):
        if not getattr(args, name):
            p.error(f"--{name.replace('_', '-')} is required (or set {env})")
    return args


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    try:
        record = build_consent_record(
            engagement_type=args.engagement_type,
            run_id=args.run_id,
            techniques=args.techniques,
            operator_object_id=args.operator_object_id,
            engagement_name=args.engagement_name,
            mvp_pillar=args.mvp_pillar,
            status=args.status,
            scope_surface=args.scope_surface,
            scope_summary=args.scope_summary,
            signed_by_provider=args.signed_by_provider,
            signature_method=args.signature_method,
            signed_date=args.signed_date,
            effective_date=args.effective_date,
            expiry_date=args.expiry_date,
            evidence_ref=args.evidence_ref,
            storage_location=args.storage_location,
            record_id=args.record_id,
            tenant_id=args.tenant_id,
            counterparty_org=args.counterparty_org,
            counterparty_contact_name=args.counterparty_contact_name,
            counterparty_contact_email=args.counterparty_contact_email,
            signed_by_counterparty=args.signed_by_counterparty,
            write_techniques=args.write_techniques,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {output}: v{record['schema_version']} consent record {record['archive']['record_id']}", file=sys.stderr)

    if args.emit_v1_core:
        core_path = output.with_suffix(".v1-core.json")
        core_path.write_text(json.dumps(v1_core(record), indent=2) + "\n", encoding="utf-8")
        print(f"wrote {core_path}: v1 replay-log-embedded core", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())

# Rejewski v1.0.2 release notes

- **Status:** Final. Tagged `v1.0.2` and published as the GitHub Release on Mon Dec 28, 2026.
- **License:** MIT
- **Previous release:** [v1.0.1](https://github.com/Cloud-Harbor-Consulting-LLC/rejewski/blob/main/docs/release-notes-v1.0.1.md) (Thu Nov 5, 2026)

## Why this release

Until now, a consent record listed the ATT&CK techniques a run was allowed to use, but nothing checked that list. v1.0.2 enforces it: a tool whose technique is not in the signed record stops before it touches the network.

It also fixes the evidence for refused calls. A Graph call that failed with 403, 404 or 429 used to log status 0, so a refusal looked like a network failure. The real status is now recorded.

Rejewski is still read-only and still covers Stage 1 (Initial Access, Discovery, read-only Collection, and token reuse).

## Upgrading from v1.0.1

1. **Add T1078.004 and T1550.001 to your consent records,** alongside the technique of each tool you run. T1078.004 is the sign-in itself; T1550.001 covers reusing the cached token. Without them, tools refuse to run. The README quickstart example shows both.
2. **If you parse replay logs,** expect real HTTP codes in `response.status_code` and `error.status_code` on failed calls. A call that got no response at all still logs 0. Logs written by earlier versions are unchanged.

v1 and v2 consent records stay valid.

## Changes in this release

### Added

- **Technique scope in the consent gate (ADR 0008 section 5.2).** Applies on every tenant, the lab included. The replay log repeats the check when it writes each entry.
- **Version 3 consent record,** with an explicit approval for writes and a list of the techniques allowed to make them. It prepares for Stage 2. No tool in this release writes to a tenant.
- **Try-it site:** [www.rejewski.dev](https://www.rejewski.dev) replays a real lab run in the browser, with its findings and an ROI calculator.
- **Weekly lab runs R020 to R026,** with replay logs, triage records and HTML reports.

### Fixed

- Failed Graph calls record their real HTTP status in all 15 tools.

## Known limits

- Password-only sign-in is the only scripted entry, so a tenant that requires MFA stops the run at the first step.
- `tool_list_inbox_rules` needs a test account with a mailbox. In the maintainers' lab it returns HTTP 404.
- When a call fails after a retry, the log records the failure but not the number of retries.

The full list of changes is in the [CHANGELOG](https://github.com/Cloud-Harbor-Consulting-LLC/rejewski/blob/main/CHANGELOG.md).

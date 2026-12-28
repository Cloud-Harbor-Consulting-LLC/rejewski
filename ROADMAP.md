# Roadmap

Rejewski v1.0 covers the first stage of an identity attack on a Microsoft 365 tenant: a stolen account signs in and reads what it can. The next stage is **Persistence**: what that same account can leave behind so it keeps access after a password reset.

![Roadmap: v1.0.2 in December 2026 and v1.0.3 in January 2027 finish Stage 1, foothold and reconnaissance. v1.1.0-preview in February 2027 and v1.1.0 in March 2027 add Stage 2, persistence.](docs/assets/roadmap.svg)

Months are targets, not commitments.

| Release | Target | What it adds |
|---|---|---|
| v1.0.2 | December 2026 | Every tool must be listed by ATT&CK technique in the signed consent record. Failed calls log their real status. |
| v1.0.3 | January 2027 | A stolen-session entry, for tenants where password-only sign-in is blocked. |
| v1.1.0-preview | February 2027 | Persistence in check-only mode: reports whether each technique would work, using reads only. |
| v1.1.0 | March 2027 | Persistence with real changes on a lab tenant, each one rolled back and verified in the same run. |

## Persistence techniques planned for v1.1

| ATT&CK technique | What the stolen account does |
|---|---|
| T1098.001 Additional Cloud Credentials | Adds a secret to an app registration it owns |
| T1671 Cloud Application Integration | Consents an app to its own data |
| T1136.003 Create Account: Cloud Account | Invites a guest |

Any run that changes a tenant will need a separate, explicit approval in the signed consent record. The proposed rules are in [ADR 0009](docs/adr/0009-stage-2-persistence-rules-of-engagement.md).

Tell us which technique matters most to you in [Discussion #148](https://github.com/Cloud-Harbor-Consulting-LLC/rejewski/discussions/148).

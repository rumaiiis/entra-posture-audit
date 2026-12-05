# Entra ID Posture Audit

[![CI](https://github.com/rumaiiis/entra-posture-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/entra-posture-audit/actions/workflows/ci.yml)

![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square) ![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)
[![CodeQL](https://github.com/rumaiiis/entra-posture-audit/actions/workflows/codeql.yml/badge.svg)](https://github.com/rumaiiis/entra-posture-audit/actions/workflows/codeql.yml)

Misconfigured identity is behind most cloud breaches. This tool runs read-only checks against an Entra ID tenant and tells you what's wrong: MFA gaps, over-permissioned apps, too many Global Admins, Conditional Access holes, guest sprawl, weak password policies.

Findings map to CIS Microsoft 365 Benchmark, ISO 27001:2022, and NIST CSF 2.0 so you can hand the report straight to compliance.

Built-in mock mode uses synthetic data, so you can try it without touching a real tenant.

![entra-posture-audit report](docs/screenshots/report.png)

## Quick start

```bash
git clone https://github.com/rumaiiis/entra-posture-audit.git
cd entra-posture-audit
pip install -e .

# mock mode -- no credentials needed
entra-posture-audit --mock
```

Output lands in `./output/` as HTML + JSON.


## Docker

```bash
docker build -t rumaiiis/entra-posture-audit .
docker run --rm rumaiiis/entra-posture-audit --help
```

## Sample output

```text
$ entra-posture-audit --mock -v

[*] Loading tenant data (mock mode)
[*] Tenant: Contoso Lab Corp (contoso-lab.test)
[*] Users: 25 | Groups: 8 | Apps: 6 | CA Policies: 3

Running checks...
  [CRITICAL] MFA-001  Admin without MFA: j.admin@contoso-lab.test (Global Administrator)
  [HIGH]     CA-001   Legacy authentication not blocked -- no CA policy denies Exchange ActiveSync/IMAP/POP3
  [HIGH]     CA-002   No conditional access policy enforcing MFA for admin roles
  [HIGH]     PRIV-001 3 Global Admins found (recommended: max 2)
  [HIGH]     PRIV-002 Permanent role assignment: s.ops@contoso-lab.test -> Global Administrator (use PIM)
  [HIGH]     APP-001  App "Legacy Sync Tool" has Mail.ReadWrite + Files.ReadWrite.All
  [HIGH]     CONSENT-002 No admin consent workflow configured
  [MEDIUM]   CA-004   CA policy "Require MFA - Pilot" is in report-only mode
  [MEDIUM]   APP-002  App "Backup Service" client secret expires in 12 days
  [MEDIUM]   APP-003  App "Legacy Sync Tool" has 1 expired client secret
  [MEDIUM]   GUEST-002 Guest invite setting: anyone in the org can invite
  [LOW]      CONSENT-001 Users can register applications without admin approval

Summary: 1 critical, 6 high, 4 medium, 1 low
Compliance: CIS 72% | ISO 27001 68% | NIST CSF 75%
HTML report saved to output/entra_posture_report.html
```

## Live tenant audit

Register an app in Entra ID with read-only Graph API permissions, grant admin consent, then:

```bash
# interactive device-code flow
entra-posture-audit --tenant-id $TENANT --client-id $CLIENT

# certificate auth (non-interactive, good for scheduled runs)
entra-posture-audit --tenant-id $TENANT --client-id $CLIENT \
    --auth-method certificate --cert-path ./cert.pem
```

### Required Graph permissions

| Permission | Why |
| --- | --- |
| Directory.Read.All | Users, groups, roles |
| Policy.Read.All | CA policies, auth settings |
| Application.Read.All | App registrations, secrets |
| AuditLog.Read.All | Sign-in and audit data |
| Reports.Read.All | Usage reports |
| User.Read.All | User properties, auth methods |
| Group.Read.All | Group membership |
| RoleManagement.Read.All | Role assignments, PIM |

## What it checks

| ID | What | Severity |
| --- | --- | --- |
| MFA-001 | Admin accounts without MFA | Critical |
| MFA-002 | Low MFA registration across the tenant | High |
| CA-001 | Legacy authentication not blocked | High |
| CA-002 | No CA policy enforcing admin MFA | High |
| CA-003 | No risky sign-in policy | High |
| CA-004 | CA policy stuck in report-only | Medium |
| CA-005 | Broad CA exclusions (break-glass gone wrong) | Medium |
| PRIV-001 | Too many Global Admins | High |
| PRIV-002 | Permanent role assignments (should be PIM) | High |
| GUEST-001 | Guest user inventory | Info |
| GUEST-002 | Anyone can invite guests | Medium |
| GUEST-003 | Guests have broad directory permissions | Medium |
| APP-001 | App with high-privilege Graph permissions | High |
| APP-002 | Client secret expiring soon | Medium |
| APP-003 | Expired client secret still on the app | Medium |
| PWD-001 | Security defaults off without CA coverage | High |
| PWD-002 | SSPR not enabled | Medium |
| CONSENT-001 | Users can register their own apps | Low |
| CONSENT-002 | No admin consent workflow configured | High |

Each finding includes evidence, remediation steps, and framework references.

## CLI options

```
--mock                  Synthetic data, no auth
--tenant-id ID          Azure tenant ID
--client-id ID          App registration client ID
--auth-method TYPE      device-code | certificate
--cert-path PATH        PEM file for cert auth
-o, --output DIR        Output directory (default: ./output)
--format html,json      Output formats
--severity LEVEL        Filter: critical, high, medium, low, info
-v, --verbose           Show check details during run
```

## Mock mode details

Generates a fake tenant ("Contoso Lab Corp") with intentional misconfigurations: 25 users, 3 Global Admins (one without MFA), 5 guests, a CA policy in report-only mode, an app with Mail.ReadWrite + Files.ReadWrite.All, expired secrets, SSPR limited to one group. All data uses .test domains and synthetic identifiers.

## Limitations

- Read-only assessment only. No remediation, no tenant modifications.
- Some checks (PIM eligibility) need Entra ID P2 licensing.
- SSPR data comes from the Graph beta endpoint.
- Point-in-time snapshot. Run it again after changes.
- Compliance mappings are guidance, not formal certification.

## Roadmap

- [x] Core checks (MFA, CA, roles, guests, apps, passwords, consent)
- [x] CIS / ISO 27001 / NIST CSF mapping
- [x] Mock mode
- [ ] Sign-in log anomaly detection
- [ ] Service principal permission audit
- [ ] Stale account detection
- [ ] Scheduled runs with diff between audits

## See also

- [cloud-audit-toolkit](https://github.com/rumaiiis/cloud-audit-toolkit) -- AWS security audit with CIS mapping
- [sentinel-coverage-dashboard](https://github.com/rumaiiis/sentinel-coverage-dashboard) -- ATT&CK coverage for Sentinel rules

## Author

**Rumais PP** -- Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT

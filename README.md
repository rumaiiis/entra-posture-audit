# Entra ID Posture Audit

[![CI](https://github.com/rumaiiis/entra-posture-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/entra-posture-audit/actions/workflows/ci.yml)

> **Status:** Initial release: mock mode fully functional, live tenant audit implemented and ready for testing

Read-only security posture assessment for Microsoft Entra ID (Azure AD) and Microsoft 365 tenants. Checks identity configuration against security best practices and maps findings to CIS Microsoft 365 Benchmark, ISO 27001:2022 Annex A, and NIST CSF 2.0.

![entra-posture-audit report](docs/screenshots/report.png)

*HTML report from mock mode (synthetic tenant data).*

## Overview

Misconfigured identity is one of the most common root causes of cloud breaches. This tool audits an Entra ID tenant for security gaps in MFA coverage, Conditional Access, privileged roles, guest access, application permissions, and password policies, then generates a prioritised report with evidence and remediation steps.

The tool uses only read-only Microsoft Graph API calls and never modifies the tenant.

A built-in mock mode uses synthetic tenant data so you can demo the tool and run tests without any Azure subscription or credentials.

## Features

- MFA coverage analysis across all users and admin accounts
- Conditional Access policy review (legacy auth block, admin MFA enforcement, risky sign-in policies, report-only detection)
- Global Administrator count and permanent vs PIM-eligible role assignments
- Guest user inventory and external collaboration settings review
- Application permission audit (high-privilege permissions, expiring and expired secrets)
- Security defaults and self-service password reset (SSPR) assessment
- User consent policy review
- Compliance mapping to CIS Microsoft 365 Benchmark, ISO 27001:2022 Annex A, and NIST CSF 2.0
- Dark-themed HTML report and structured JSON output
- Mock mode with synthetic tenant data for demo and testing

## Architecture

```mermaid
flowchart TD
    A[CLI] --> B{Mode}
    B -->|--mock| C[Mock Client<br/>Synthetic Data]
    B -->|Live| D[Auth Module<br/>Device Code / Certificate]
    D --> E[Graph Client<br/>Read-Only API]
    C --> F[Check Engine]
    E --> F
    F --> G[MFA Checks]
    F --> H[CA Policy Checks]
    F --> I[Privileged Role Checks]
    F --> J[Guest Access Checks]
    F --> K[App Permission Checks]
    F --> L[Password Settings Checks]
    F --> M[User Consent Checks]
    G --> N[Compliance Mapper<br/>CIS / ISO / NIST]
    H --> N
    I --> N
    J --> N
    K --> N
    L --> N
    M --> N
    N --> O[Reporter]
    O --> P[HTML Report]
    O --> Q[JSON Report]
```

## Required Graph API Permissions

For live tenant audit, register an app in Entra ID with these **application** permissions (all read-only):

| Permission | Purpose |
| --- | --- |
| Directory.Read.All | User, group, and role enumeration |
| Policy.Read.All | Conditional Access, authorization, and authentication policies |
| Application.Read.All | App registrations, permissions, and credentials |
| AuditLog.Read.All | Sign-in and audit log data |
| Reports.Read.All | Usage and security reports |
| User.Read.All | User properties and authentication methods |
| Group.Read.All | Group membership |
| RoleManagement.Read.All | Role assignments and PIM eligibility |

Grant admin consent for these permissions in the Azure portal.

## Installation

```bash
git clone https://github.com/rumaiiis/entra-posture-audit.git
cd entra-posture-audit
pip install -e .
```

Or install dependencies directly:

```bash
pip install -r requirements.txt
```

## Usage

### Mock mode (no Azure credentials required)

```bash
entra-posture-audit --mock
```

or:

```bash
PYTHONPATH=src python3 -m entra_posture_audit.cli --mock
```

This runs all checks against a synthetic tenant ("Contoso Lab Corp") and generates HTML and JSON reports in `./output/`.

### Live tenant audit

```bash
# Device-code flow (interactive)
entra-posture-audit --tenant-id YOUR_TENANT_ID --client-id YOUR_CLIENT_ID

# Certificate-based auth (non-interactive)
entra-posture-audit --tenant-id YOUR_TENANT_ID --client-id YOUR_CLIENT_ID \
    --auth-method certificate --cert-path ./cert.pem
```

### Options

```
--mock                  Use synthetic data (no auth required)
--tenant-id ID          Azure tenant ID
--client-id ID          App registration client ID
--auth-method TYPE      device-code or certificate (default: device-code)
--cert-path PATH        Certificate file for cert auth
--cert-password PASS    Certificate password
-o, --output DIR        Output directory (default: ./output)
--format html,json      Output formats (default: html,json)
--severity LEVEL        Minimum severity: critical, high, medium, low, info (default: low)
-v, --verbose           Verbose output
```

### Sample output (mock mode)

```
Running in mock mode with synthetic tenant: Contoso Lab Corp

Running 7 check categories...

  [FAIL (2 findings)] MFA Coverage
  [FAIL (5 findings)] Conditional Access
  [FAIL (2 findings)] Privileged Roles
  [FAIL (3 findings)] Guest and External Collaboration
  [FAIL (3 findings)] Application Permissions
  [FAIL (2 findings)] Password and Security Settings
  [FAIL (2 findings)] User Consent Settings

Total findings: 19
  CRITICAL: 1
  HIGH: 6
  MEDIUM: 8
  LOW: 1
  INFO: 3
```

## Audit Checks

| Check ID | Title | Severity | CIS Benchmark | ISO 27001 | NIST CSF |
| --- | --- | --- | --- | --- | --- |
| MFA-001 | Admin accounts without MFA | Critical | 1.1.1 | A.8.5 | PR.AA-01 |
| MFA-002 | Low MFA registration coverage | High/Medium | 1.1.2 | A.8.5 | PR.AA-01 |
| CA-001 | Legacy auth not blocked | High | 1.1.6 | A.8.5 | PR.AA-03 |
| CA-002 | MFA not enforced for admins | High | 1.1.1 | A.8.2 | PR.AA-05 |
| CA-003 | No risky sign-in policy | High | 1.2.1 | A.8.5 | PR.AA-03 |
| CA-004 | Policy in report-only mode | Medium | 1.2 | A.8.3 | PR.AA-05 |
| CA-005 | Broad CA policy exclusions | Medium | 1.2 | A.8.3 | PR.AA-05 |
| PRIV-001 | Too many Global Admins | High | 1.1.6 | A.8.2 | PR.AA-05 |
| PRIV-002 | Permanent role assignments | High | 1.1.4 | A.8.2 | PR.AA-05 |
| GUEST-001 | Guest users present | Info | 1.3 | A.6.1 | PR.AA-01 |
| GUEST-002 | All users can invite guests | Medium | 1.3.1 | A.8.3 | PR.AA-05 |
| GUEST-003 | Broad guest permissions | Medium | 1.3.1 | A.8.3 | PR.AA-05 |
| APP-001 | High-privilege app permissions | High | 2.1 | A.8.3 | PR.AA-05 |
| APP-002 | Secret expiring soon | Medium | 2.2 | A.8.5 | PR.AA-02 |
| APP-003 | Expired secret | Medium | 2.2 | A.8.5 | PR.AA-02 |
| PWD-001 | Security defaults disabled | High/Info | 1.1.3 | A.8.5 | PR.AA-03 |
| PWD-002 | SSPR not enabled | Medium | 1.1.5 | A.8.5 | PR.AA-01 |
| PWD-003 | SSPR limited coverage | Medium | 1.1.5 | A.8.5 | PR.AA-01 |
| CONSENT-001 | Users can register apps | Low | 2.3 | A.8.3 | PR.AA-05 |
| CONSENT-002 | No consent policy | High | 2.3 | A.8.3 | PR.AA-05 |
| CONSENT-003 | Permissive consent policy | Medium | 2.3 | A.8.3 | PR.AA-05 |

## Mock Mode

The mock mode generates a synthetic tenant ("Contoso Lab Corp") with deliberate security gaps:

- 25 users (20 members + 3 admins + 2 disabled)
- 3 Global Admins (1 without MFA)
- 8 users without MFA registered
- 5 guest users
- CA policy requiring admin MFA in report-only mode
- No risky sign-in CA policy
- 1 app with Mail.ReadWrite + Files.ReadWrite.All permissions
- 1 app with an expired client secret, 1 with a secret expiring within 30 days
- Security defaults off (with CA policies active)
- SSPR enabled for limited groups only

All mock data uses the .test TLD and synthetic identifiers. No real tenant data is included.

## Limitations

- **Read-only**: The tool assesses configuration but does not remediate. All changes must be made manually in the Azure portal or via other tools.
- **Permission requirements**: Live audit needs admin-consented Graph API permissions. Some checks (PIM eligibility) require Entra ID P2 licensing.
- **Beta endpoints**: SSPR and some authentication methods policy data come from the Microsoft Graph beta endpoint, which may change without notice.
- **Point-in-time**: The audit captures the tenant state at the moment it runs. Configuration may change between audits.
- **No sign-in log analysis**: The tool does not analyse historical sign-in logs for anomalies. It checks configuration only.
- **Compliance mapping is guidance**: The CIS, ISO 27001, and NIST CSF references are approximate mappings. They do not constitute a formal compliance assessment.

## Roadmap

- [x] Core audit checks (MFA, CA, privileged roles, guests, apps, passwords, consent)
- [x] Compliance mapping (CIS, ISO 27001, NIST CSF)
- [x] Mock mode with synthetic data
- [x] HTML and JSON reports
- [ ] Sign-in log anomaly detection (failed logins, impossible travel, legacy auth usage)
- [ ] Service principal permission audit (delegated vs application)
- [ ] Stale account detection (last sign-in date analysis)
- [ ] Export to CSV for spreadsheet workflows
- [ ] Scheduled audit with diff comparison between runs
- [ ] Additional framework mappings (SOC 2, PCI DSS)

## Tech Stack

Python, Microsoft Graph API, MSAL, Jinja2

## See Also

- [cloud-audit-toolkit](https://github.com/rumaiiis/cloud-audit-toolkit) -- AWS security audit with CIS Benchmark mapping and IAM analysis
- [sentinel-coverage-dashboard](https://github.com/rumaiiis/sentinel-coverage-dashboard) -- MITRE ATT&CK coverage mapping for Sentinel analytics rules

## Author

**Rumais PP** · Cyber Threat Detection Engineer · [rumaiiis.github.io](https://rumaiiis.github.io) · [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT

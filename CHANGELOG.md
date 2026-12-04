# Changelog

## 0.3.0

- CIS Microsoft 365 Benchmark, ISO 27001:2022, and NIST CSF 2.0 mapping on all findings
- Mock mode with synthetic Contoso Lab Corp tenant (25 users, misconfigured CA, expired secrets)
- Certificate-based authentication for non-interactive scheduled runs
- Severity filtering on CLI output and HTML reports
- Inline SVG charts in HTML report (compliance score gauge, severity breakdown, check heatmap)
- 42 tests passing

## 0.2.0

- Conditional Access policy analysis (legacy auth blocking, report-only detection, broad exclusions)
- Privileged role checks (Global Admin count, permanent vs PIM assignments)
- Guest user inventory with permission sprawl detection
- App registration audit (high-privilege Graph permissions, secret expiry tracking)
- Password and consent policy checks (SSPR, security defaults, admin consent workflow)
- JSON export alongside HTML reports

## 0.1.0

- Initial release
- MFA gap detection for admin and standard accounts
- Device-code authentication flow against Microsoft Graph
- HTML report with evidence, remediation steps, and severity ratings
- 15 built-in checks across identity, access, and configuration domains

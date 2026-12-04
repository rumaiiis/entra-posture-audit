"""Conditional Access policy gap analysis -- identifies missing coverage areas."""

from __future__ import annotations

from typing import Any

from entra_posture_audit.models import CheckResult, Finding


EXPECTED_CA_COVERAGE = [
    {
        "id": "gap-legacy-block",
        "title": "Block legacy authentication",
        "description": "Policy that blocks Exchange ActiveSync and other legacy client types",
        "severity": "high",
        "check": lambda policies: any(
            p.get("state") == "enabled"
            and "block" in p.get("grantControls", {}).get("builtInControls", [])
            and any(t in p.get("conditions", {}).get("clientAppTypes", [])
                    for t in ("exchangeActiveSync", "other"))
            for p in policies
        ),
    },
    {
        "id": "gap-admin-mfa",
        "title": "Require MFA for all admin roles",
        "description": "Enforced (not report-only) MFA requirement for privileged directory roles",
        "severity": "critical",
        "check": lambda policies: any(
            p.get("state") == "enabled"
            and "mfa" in p.get("grantControls", {}).get("builtInControls", [])
            and p.get("conditions", {}).get("users", {}).get("includeRoles")
            for p in policies
        ),
    },
    {
        "id": "gap-all-users-mfa",
        "title": "Require MFA for all users",
        "description": "Baseline MFA policy covering all users, not just admins",
        "severity": "high",
        "check": lambda policies: any(
            p.get("state") == "enabled"
            and "mfa" in p.get("grantControls", {}).get("builtInControls", [])
            and "All" in p.get("conditions", {}).get("users", {}).get("includeUsers", [])
            for p in policies
        ),
    },
    {
        "id": "gap-risky-signin",
        "title": "Block or require MFA for risky sign-ins",
        "description": "Risk-based Conditional Access for compromised credential detection",
        "severity": "high",
        "check": lambda policies: any(
            p.get("state") == "enabled"
            and "riskLevel" in str(p.get("conditions", {}))
            for p in policies
        ),
    },
    {
        "id": "gap-compliant-device",
        "title": "Require compliant or hybrid-joined device",
        "description": "Device-based access control for corporate resource access",
        "severity": "medium",
        "check": lambda policies: any(
            p.get("state") == "enabled"
            and any(
                ctrl in p.get("grantControls", {}).get("builtInControls", [])
                for ctrl in ("compliantDevice", "domainJoinedDevice")
            )
            for p in policies
        ),
    },
    {
        "id": "gap-guest-restrictions",
        "title": "Restrict guest/external user access",
        "description": "Conditional Access policy scoping external users to limited apps or requiring MFA",
        "severity": "medium",
        "check": lambda policies: any(
            p.get("state") == "enabled"
            and (
                "GuestsOrExternalUsers" in str(p.get("conditions", {}).get("users", {}))
                or any(
                    "EXT" in str(u) or "guest" in str(u).lower()
                    for u in p.get("conditions", {}).get("users", {}).get("includeUsers", [])
                )
            )
            for p in policies
        ),
    },
    {
        "id": "gap-location-based",
        "title": "Block access from untrusted locations",
        "description": "Named locations with block or MFA for access outside trusted networks",
        "severity": "medium",
        "check": lambda policies: any(
            p.get("state") == "enabled"
            and "locations" in str(p.get("conditions", {})).lower()
            for p in policies
        ),
    },
    {
        "id": "gap-app-protection",
        "title": "Require approved client app or app protection",
        "description": "Mobile access restricted to managed apps (Intune MAM)",
        "severity": "low",
        "check": lambda policies: any(
            p.get("state") == "enabled"
            and any(
                ctrl in p.get("grantControls", {}).get("builtInControls", [])
                for ctrl in ("approvedApplication", "compliantApplication")
            )
            for p in policies
        ),
    },
]


def check_ca_gap_analysis(client: Any) -> CheckResult:
    findings: list[Finding] = []
    policies = client.get_conditional_access_policies()

    covered = 0
    total = len(EXPECTED_CA_COVERAGE)

    for gap in EXPECTED_CA_COVERAGE:
        try:
            is_covered = gap["check"](policies)
        except Exception:
            is_covered = False

        if not is_covered:
            findings.append(Finding(
                check_id=f"CAGAP-{gap['id']}",
                title=f"Missing CA coverage: {gap['title']}",
                severity=gap["severity"],
                description=gap["description"],
                evidence=f"No enabled policy matching this coverage area found",
                remediation=f"Create and enable a Conditional Access policy for: {gap['title']}",
            ))
        else:
            covered += 1

    coverage_pct = (covered / total * 100) if total > 0 else 0

    if coverage_pct < 50:
        findings.append(Finding(
            check_id="CAGAP-low-coverage",
            title=f"Low CA coverage score: {coverage_pct:.0f}%",
            severity="critical",
            description=(
                f"Only {covered}/{total} expected Conditional Access coverage "
                f"areas are addressed. This leaves significant gaps in identity protection."
            ),
            evidence=f"Coverage: {covered}/{total} ({coverage_pct:.0f}%)",
            remediation="Review and implement the missing coverage areas listed above.",
        ))

    return CheckResult(
        check_name="Conditional Access Gap Analysis",
        passed=len(findings) == 0,
        findings=findings,
    )

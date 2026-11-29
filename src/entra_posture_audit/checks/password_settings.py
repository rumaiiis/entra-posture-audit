"""Password policy, security defaults, and SSPR checks."""

from __future__ import annotations

from typing import Any

from entra_posture_audit.models import CheckResult, Finding


def check_password_settings(client: Any) -> CheckResult:
    """Check security defaults, SSPR, and password policy."""
    findings: list[Finding] = []

    sec_defaults = client.get_security_defaults()
    is_sd_enabled = sec_defaults.get("isEnabled", False)

    ca_policies = client.get_conditional_access_policies()
    has_active_ca = any(
        p.get("state") == "enabled" for p in ca_policies
    )

    if not is_sd_enabled:
        if has_active_ca:
            findings.append(Finding(
                check_id="PWD-001",
                title="Security defaults disabled (CA policies active)",
                severity="info",
                description=(
                    "Security defaults are disabled, but Conditional Access "
                    "policies are in use. Security defaults and CA policies "
                    "are mutually exclusive, so this is expected when CA "
                    "policies are deployed."
                ),
                evidence="Security defaults: disabled, active CA policies found",
                remediation=(
                    "Verify that your Conditional Access policies provide "
                    "equivalent or better protection than security defaults "
                    "(MFA for all users, block legacy auth, protect admins)."
                ),
            ))
        else:
            findings.append(Finding(
                check_id="PWD-001",
                title="Security defaults disabled without compensating controls",
                severity="high",
                description=(
                    "Security defaults are disabled and no active Conditional "
                    "Access policies were found. This leaves the tenant "
                    "without baseline protections like mandatory MFA."
                ),
                evidence="Security defaults: disabled, no active CA policies",
                remediation=(
                    "Enable security defaults for baseline protection, or "
                    "deploy Conditional Access policies to enforce MFA, "
                    "block legacy auth, and protect admin accounts."
                ),
            ))

    methods_policy = client.get_authentication_methods_policy()
    sspr = methods_policy.get("selfServicePasswordReset", {})
    sspr_enabled = sspr.get("isEnabled", False)
    sspr_groups = sspr.get("includedGroups", [])

    if not sspr_enabled:
        findings.append(Finding(
            check_id="PWD-002",
            title="Self-service password reset not enabled",
            severity="medium",
            description=(
                "SSPR is not enabled. Users cannot reset their own "
                "passwords, increasing help desk load and potentially "
                "delaying recovery during incidents."
            ),
            evidence="SSPR: disabled",
            remediation=(
                "Enable SSPR for all users. Require at least two "
                "authentication methods for password reset."
            ),
        ))
    elif sspr_groups and len(sspr_groups) < 2:
        findings.append(Finding(
            check_id="PWD-003",
            title="SSPR enabled for limited groups only",
            severity="medium",
            description=(
                "SSPR is enabled but only for a limited set of groups. "
                "Users outside these groups cannot self-service reset."
            ),
            evidence=f"SSPR included groups: {len(sspr_groups)}",
            remediation=(
                "Expand SSPR to cover all users, or add all relevant "
                "groups to the SSPR scope."
            ),
        ))

    return CheckResult(
        check_name="Password and Security Settings",
        passed=len(findings) == 0,
        findings=findings,
    )

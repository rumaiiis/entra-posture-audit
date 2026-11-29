"""User consent settings checks."""

from __future__ import annotations

from typing import Any

from entra_posture_audit.models import CheckResult, Finding


def check_user_consent(client: Any) -> CheckResult:
    """Check user consent configuration for applications."""
    findings: list[Finding] = []
    authz = client.get_authorization_policy()

    defaults = authz.get("defaultUserRolePermissions", {})
    can_create_apps = defaults.get("allowedToCreateApps", False)
    consent_policies = defaults.get("permissionGrantPoliciesAssigned", [])

    if can_create_apps:
        findings.append(Finding(
            check_id="CONSENT-001",
            title="Users can register applications",
            severity="low",
            description=(
                "All users are allowed to register applications in the "
                "directory. This can lead to unmanaged application "
                "registrations."
            ),
            evidence="allowedToCreateApps: True",
            remediation=(
                "Restrict application registration to admins or specific "
                "roles. Set 'Users can register applications' to No in "
                "Entra ID user settings."
            ),
        ))

    restrictive_policy = "managePermissionGrantsForSelf.microsoft-user-default-low"
    has_restrictive = restrictive_policy in consent_policies

    if not consent_policies:
        findings.append(Finding(
            check_id="CONSENT-002",
            title="No user consent policy configured",
            severity="high",
            description=(
                "No permission grant policy is assigned. Users may be able "
                "to consent to any application permission, including "
                "dangerous ones."
            ),
            evidence="permissionGrantPoliciesAssigned: empty",
            remediation=(
                "Configure a user consent policy. At minimum, allow "
                "consent only for verified publishers and low-risk "
                "permissions."
            ),
        ))
    elif not has_restrictive:
        policy_names = ", ".join(consent_policies)
        findings.append(Finding(
            check_id="CONSENT-003",
            title="User consent policy may be too permissive",
            severity="medium",
            description=(
                "The configured consent policy does not match the "
                "recommended restrictive setting. Users may be able to "
                "consent to permissions beyond verified-publisher, "
                "low-risk apps."
            ),
            evidence=f"Active policies: {policy_names}",
            remediation=(
                "Set the user consent policy to allow consent only for "
                "apps from verified publishers requesting low-impact "
                "permissions."
            ),
        ))

    return CheckResult(
        check_name="User Consent Settings",
        passed=len(findings) == 0,
        findings=findings,
    )

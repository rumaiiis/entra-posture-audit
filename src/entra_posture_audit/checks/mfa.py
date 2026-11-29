"""MFA coverage checks."""

from __future__ import annotations

import logging
from typing import Any

from entra_posture_audit.models import CheckResult, Finding

logger = logging.getLogger(__name__)

STRONG_AUTH_TYPES = {
    "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod",
    "#microsoft.graph.fido2AuthenticationMethod",
    "#microsoft.graph.windowsHelloForBusinessAuthenticationMethod",
    "#microsoft.graph.phoneAuthenticationMethod",
    "#microsoft.graph.softwareOathAuthenticationMethod",
    "#microsoft.graph.temporaryAccessPassAuthenticationMethod",
}

GLOBAL_ADMIN_TEMPLATE = "62e90394-69f5-4237-9190-012177145e10"


def _has_strong_mfa(methods: list[dict[str, Any]]) -> bool:
    """Check if any registered method is a strong MFA method."""
    return any(
        m.get("@odata.type") in STRONG_AUTH_TYPES
        for m in methods
    )


def _get_admin_user_ids(client: Any) -> set[str]:
    """Get user IDs of all admin role members."""
    admin_ids: set[str] = set()
    for role in client.get_directory_roles():
        for member in role.get("members", []):
            admin_ids.add(member["id"])
    return admin_ids


def check_mfa_coverage(client: Any) -> CheckResult:
    """Check MFA registration coverage across all enabled users."""
    findings: list[Finding] = []
    users = [u for u in client.get_users() if u.get("accountEnabled")]
    admin_ids = _get_admin_user_ids(client)

    users_without_mfa: list[str] = []
    admins_without_mfa: list[str] = []

    for user in users:
        uid = user["id"]
        methods = client.get_auth_methods(uid)
        if not _has_strong_mfa(methods):
            upn = user.get("userPrincipalName", uid)
            users_without_mfa.append(upn)
            if uid in admin_ids:
                admins_without_mfa.append(upn)

    if admins_without_mfa:
        findings.append(Finding(
            check_id="MFA-001",
            title="Admin accounts without MFA",
            severity="critical",
            description=(
                f"{len(admins_without_mfa)} admin account(s) do not have a "
                "strong MFA method registered. Admin accounts are high-value "
                "targets and must have MFA enabled."
            ),
            evidence=f"Admins without MFA: {', '.join(admins_without_mfa)}",
            remediation=(
                "Register a strong MFA method (Microsoft Authenticator, "
                "FIDO2, or Windows Hello) for all admin accounts."
            ),
        ))

    total_enabled = len(users)
    if total_enabled > 0:
        pct_without = len(users_without_mfa) / total_enabled * 100
        if pct_without > 20:
            severity = "high"
        elif pct_without > 5:
            severity = "medium"
        else:
            severity = None

        if severity:
            findings.append(Finding(
                check_id="MFA-002",
                title="Low MFA registration coverage",
                severity=severity,
                description=(
                    f"{len(users_without_mfa)} of {total_enabled} enabled "
                    f"users ({pct_without:.0f}%) do not have a strong MFA "
                    "method registered."
                ),
                evidence=(
                    f"Users without MFA: {', '.join(users_without_mfa[:10])}"
                    + (f" ... and {len(users_without_mfa) - 10} more"
                       if len(users_without_mfa) > 10 else "")
                ),
                remediation=(
                    "Enable an MFA registration campaign and enforce MFA via "
                    "Conditional Access policies for all users."
                ),
            ))

    return CheckResult(
        check_name="MFA Coverage",
        passed=len(findings) == 0,
        findings=findings,
    )

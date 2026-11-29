"""Application permission and secret expiry checks."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from entra_posture_audit.models import CheckResult, Finding

HIGH_PRIVILEGE_PERMISSIONS = {
    "Mail.ReadWrite",
    "Mail.ReadWrite.All",
    "Files.ReadWrite.All",
    "Directory.ReadWrite.All",
    "RoleManagement.ReadWrite.Directory",
    "Application.ReadWrite.All",
    "AppRoleAssignment.ReadWrite.All",
    "User.ReadWrite.All",
    "Group.ReadWrite.All",
    "Sites.ReadWrite.All",
}

SECRET_EXPIRY_WARN_DAYS = 30


def check_app_permissions(client: Any) -> CheckResult:
    """Check application permissions and credential expiry."""
    findings: list[Finding] = []
    apps = client.get_applications()
    now = datetime.now(timezone.utc)

    for app in apps:
        app_name = app.get("displayName", "Unknown")

        resolved = app.get("_resolvedPermissions", [])
        dangerous = [p for p in resolved if p in HIGH_PRIVILEGE_PERMISSIONS]
        if dangerous:
            findings.append(Finding(
                check_id="APP-001",
                title=f"High-privilege permissions on app: {app_name}",
                severity="high",
                description=(
                    f"Application '{app_name}' has high-privilege "
                    f"permissions: {', '.join(dangerous)}. These grant "
                    "broad access and should be reviewed."
                ),
                evidence=f"Permissions: {', '.join(dangerous)}",
                remediation=(
                    "Review whether the application needs these "
                    "permissions. Apply least-privilege by reducing to "
                    "the minimum required permissions."
                ),
            ))

        for cred in app.get("passwordCredentials", []):
            end_str = cred.get("endDateTime", "")
            if not end_str:
                continue
            try:
                end_dt = datetime.fromisoformat(end_str.replace("Z", "+00:00"))
            except ValueError:
                continue

            cred_name = cred.get("displayName", cred.get("keyId", "unknown"))

            if end_dt < now:
                findings.append(Finding(
                    check_id="APP-003",
                    title=f"Expired secret on app: {app_name}",
                    severity="medium",
                    description=(
                        f"Application '{app_name}' has an expired client "
                        f"secret '{cred_name}'. Expired secrets should be "
                        "removed to reduce confusion and attack surface."
                    ),
                    evidence=f"Secret '{cred_name}' expired: {end_str}",
                    remediation=(
                        "Remove the expired secret from the app "
                        "registration. If the application still needs "
                        "authentication, rotate to a new secret or use "
                        "certificate-based credentials."
                    ),
                ))
            elif (end_dt - now).days <= SECRET_EXPIRY_WARN_DAYS:
                findings.append(Finding(
                    check_id="APP-002",
                    title=f"Secret expiring soon on app: {app_name}",
                    severity="medium",
                    description=(
                        f"Application '{app_name}' has a client secret "
                        f"'{cred_name}' expiring within "
                        f"{SECRET_EXPIRY_WARN_DAYS} days."
                    ),
                    evidence=(
                        f"Secret '{cred_name}' expires: {end_str} "
                        f"({(end_dt - now).days} days remaining)"
                    ),
                    remediation=(
                        "Rotate the secret before it expires. Consider "
                        "switching to certificate-based credentials for "
                        "better security."
                    ),
                ))

    return CheckResult(
        check_name="Application Permissions",
        passed=len(findings) == 0,
        findings=findings,
    )

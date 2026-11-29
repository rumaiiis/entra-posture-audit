"""Guest user and external collaboration checks."""

from __future__ import annotations

from typing import Any

from entra_posture_audit.models import CheckResult, Finding


def check_guest_external(client: Any) -> CheckResult:
    """Check guest user count and external collaboration settings."""
    findings: list[Finding] = []
    guests = client.get_guest_users()
    authz = client.get_authorization_policy()

    if len(guests) > 0:
        findings.append(Finding(
            check_id="GUEST-001",
            title="Guest users present in tenant",
            severity="info",
            description=(
                f"{len(guests)} guest user(s) found. Guest accounts "
                "provide external users access to tenant resources. "
                "Review regularly to ensure access is still needed."
            ),
            evidence=(
                "Guest users: "
                + ", ".join(g.get("displayName", "unknown") for g in guests[:5])
                + (f" ... and {len(guests) - 5} more"
                   if len(guests) > 5 else "")
            ),
            remediation=(
                "Review guest accounts quarterly. Remove guests who no "
                "longer need access. Use access reviews in Entra ID "
                "Governance if available."
            ),
        ))

    invite_setting = authz.get("allowInvitesFrom", "")
    if invite_setting == "everyone":
        findings.append(Finding(
            check_id="GUEST-002",
            title="All users can invite guest users",
            severity="medium",
            description=(
                "The tenant allows all users (including guests) to send "
                "B2B invitations. This can lead to uncontrolled external "
                "access growth."
            ),
            evidence=f"allowInvitesFrom: {invite_setting}",
            remediation=(
                "Restrict guest invitations to admins and users in the "
                "Guest Inviter role. Set allowInvitesFrom to "
                "'adminsAndGuestInviters' or 'adminsGuestInvitersAndAllMembers'."
            ),
        ))

    guest_role = authz.get("guestUserRoleId", "")
    restrictive_role = "2af84b1e-32c8-42b7-82bc-daa82404023b"
    if guest_role != restrictive_role:
        findings.append(Finding(
            check_id="GUEST-003",
            title="Guest users have broad default permissions",
            severity="medium",
            description=(
                "Guest users have permissions beyond the most restrictive "
                "level. They may be able to enumerate users and groups."
            ),
            evidence=f"guestUserRoleId: {guest_role}",
            remediation=(
                "Set the guest user role to the most restrictive option "
                "(Restricted Guest User) to limit what guests can "
                "enumerate in the directory."
            ),
        ))

    return CheckResult(
        check_name="Guest and External Collaboration",
        passed=len(findings) == 0,
        findings=findings,
    )

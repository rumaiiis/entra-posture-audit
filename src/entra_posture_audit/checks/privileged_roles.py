"""Privileged role and Global Admin checks."""

from __future__ import annotations

from typing import Any

from entra_posture_audit.models import CheckResult, Finding

GLOBAL_ADMIN_TEMPLATE = "62e90394-69f5-4237-9190-012177145e10"
MAX_GLOBAL_ADMINS = 2


def check_privileged_roles(client: Any) -> CheckResult:
    """Check privileged role assignments and Global Admin count."""
    findings: list[Finding] = []
    roles = client.get_directory_roles()
    pim_eligible = client.get_pim_eligible_assignments()
    role_assignments = client.get_role_assignments()

    pim_principal_ids = {a.get("principalId") for a in pim_eligible}

    global_admins: list[str] = []
    for role in roles:
        template_id = role.get("roleTemplateId", "")
        if template_id == GLOBAL_ADMIN_TEMPLATE:
            for member in role.get("members", []):
                upn = member.get("userPrincipalName", member.get("id"))
                global_admins.append(upn)

    if len(global_admins) > MAX_GLOBAL_ADMINS:
        findings.append(Finding(
            check_id="PRIV-001",
            title="Too many Global Administrators",
            severity="high",
            description=(
                f"There are {len(global_admins)} Global Administrators. "
                f"Best practice recommends no more than {MAX_GLOBAL_ADMINS}. "
                "Each Global Admin has unrestricted access to the tenant."
            ),
            evidence=f"Global Admins: {', '.join(global_admins)}",
            remediation=(
                "Reduce the number of permanent Global Admins. "
                "Use PIM (Privileged Identity Management) for just-in-time "
                "elevation and assign least-privilege roles where possible."
            ),
        ))

    permanent_admins: list[str] = []
    for assignment in role_assignments:
        principal = assignment.get("principalId", "")
        if principal not in pim_principal_ids:
            role_def_id = assignment.get("roleDefinitionId", "")
            role_name = role_def_id
            for rd in client.get_role_definitions():
                if rd["id"] == role_def_id:
                    role_name = rd["displayName"]
                    break
            permanent_admins.append(f"{principal} ({role_name})")

    if permanent_admins:
        findings.append(Finding(
            check_id="PRIV-002",
            title="Permanent privileged role assignments found",
            severity="high",
            description=(
                f"{len(permanent_admins)} role assignment(s) are permanent "
                "rather than PIM-eligible. Permanent assignments increase "
                "the attack surface if an account is compromised."
            ),
            evidence=(
                "Permanent assignments: "
                + "; ".join(permanent_admins[:5])
                + (f" ... and {len(permanent_admins) - 5} more"
                   if len(permanent_admins) > 5 else "")
            ),
            remediation=(
                "Convert permanent role assignments to PIM-eligible "
                "assignments with time-limited activation and approval "
                "workflows."
            ),
        ))

    return CheckResult(
        check_name="Privileged Roles",
        passed=len(findings) == 0,
        findings=findings,
    )

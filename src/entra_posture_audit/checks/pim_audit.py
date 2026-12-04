"""Privileged Identity Management (PIM) audit checks."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from entra_posture_audit.models import CheckResult, Finding


def check_pim(client: Any) -> CheckResult:
    findings: list[Finding] = []

    role_assignments = client.get_role_assignments()
    role_defs = {r["id"]: r for r in client.get_role_definitions()}
    pim_eligible = client.get_pim_eligible_assignments()

    permanent_admins: list[dict] = []
    for ra in role_assignments:
        role_id = ra.get("roleDefinitionId", "")
        role = role_defs.get(role_id, {})
        role_name = role.get("displayName", "Unknown")

        is_privileged = any(
            kw in role_name.lower()
            for kw in ("global admin", "privileged", "exchange admin",
                       "sharepoint admin", "user admin")
        )
        if is_privileged:
            permanent_admins.append({
                "principal_id": ra.get("principalId"),
                "role": role_name,
                "scope": ra.get("directoryScopeId", "/"),
            })

    if len(permanent_admins) > 2:
        findings.append(Finding(
            check_id="PIM-001",
            title=f"Too many permanent privileged role assignments ({len(permanent_admins)})",
            severity="high",
            description=(
                f"Found {len(permanent_admins)} permanent (non-PIM) privileged "
                "role assignments. Permanent admin access increases risk of "
                "credential compromise and lateral movement."
            ),
            evidence=", ".join(
                f"{a['principal_id']} ({a['role']})" for a in permanent_admins[:5]
            ),
            remediation=(
                "Convert permanent role assignments to PIM eligible assignments. "
                "Users should activate their role only when needed, with time-limited access."
            ),
        ))

    if not pim_eligible:
        findings.append(Finding(
            check_id="PIM-002",
            title="No PIM eligible role assignments configured",
            severity="high",
            description=(
                "No PIM (Privileged Identity Management) eligible role assignments found. "
                "All privileged access appears to be permanently assigned."
            ),
            evidence="PIM eligible assignments: 0",
            remediation=(
                "Enable PIM and convert permanent admin role assignments to "
                "eligible assignments. Requires Entra ID P2 licensing."
            ),
        ))

    now = datetime.now(timezone.utc)
    for assignment in pim_eligible:
        schedule = assignment.get("scheduleInfo", {})
        expiration = schedule.get("expiration", {})
        end_str = expiration.get("endDateTime")
        if end_str:
            try:
                end_dt = datetime.fromisoformat(end_str.replace("Z", "+00:00"))
                remaining = (end_dt - now).days
                if remaining > 365:
                    findings.append(Finding(
                        check_id="PIM-003",
                        title="PIM eligible assignment with long expiry",
                        severity="medium",
                        description=(
                            f"PIM eligible assignment for principal "
                            f"{assignment.get('principalId')} expires in {remaining} days. "
                            "Long-lived eligible assignments reduce the security benefit of PIM."
                        ),
                        evidence=f"Expiry: {end_str} ({remaining} days remaining)",
                        remediation="Set PIM eligible assignment expiry to 180 days or less.",
                    ))
            except (ValueError, TypeError):
                pass

    global_admins = [
        a for a in permanent_admins
        if "global admin" in a["role"].lower()
    ]
    if len(global_admins) > 2:
        findings.append(Finding(
            check_id="PIM-004",
            title=f"Excessive permanent Global Administrators ({len(global_admins)})",
            severity="critical",
            description=(
                f"Found {len(global_admins)} permanent Global Administrator assignments. "
                "Microsoft recommends no more than 2 permanent Global Admins."
            ),
            evidence=", ".join(a["principal_id"] for a in global_admins),
            remediation=(
                "Reduce permanent Global Admin assignments to 2 break-glass accounts. "
                "Move other admins to PIM eligible assignments."
            ),
        ))

    unique_admins = {a["principal_id"] for a in permanent_admins}
    multi_role = []
    for uid in unique_admins:
        roles = [a["role"] for a in permanent_admins if a["principal_id"] == uid]
        if len(roles) > 1:
            multi_role.append((uid, roles))

    if multi_role:
        for uid, roles in multi_role:
            findings.append(Finding(
                check_id="PIM-005",
                title=f"User with multiple privileged roles: {uid}",
                severity="medium",
                description=(
                    f"User {uid} holds {len(roles)} privileged roles: "
                    f"{', '.join(roles)}. Separation of duties recommends "
                    "minimizing role stacking."
                ),
                evidence=f"Roles: {', '.join(roles)}",
                remediation="Review if all roles are necessary. Distribute across separate accounts.",
            ))

    return CheckResult(
        check_name="Privileged Identity Management",
        passed=len(findings) == 0,
        findings=findings,
    )

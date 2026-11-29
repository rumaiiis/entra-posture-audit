"""Conditional Access policy checks."""

from __future__ import annotations

from typing import Any

from entra_posture_audit.models import CheckResult, Finding


def check_conditional_access(client: Any) -> CheckResult:
    """Check Conditional Access policies for gaps."""
    findings: list[Finding] = []
    policies = client.get_conditional_access_policies()

    has_legacy_block = False
    has_admin_mfa = False
    has_risky_signin = False
    report_only_policies: list[str] = []

    for policy in policies:
        state = policy.get("state", "")
        name = policy.get("displayName", "Unknown")
        conditions = policy.get("conditions", {})
        grants = policy.get("grantControls", {})
        controls = grants.get("builtInControls", [])
        client_types = conditions.get("clientAppTypes", [])
        users_cond = conditions.get("users", {})

        if state == "enabledForReportingButNotEnforced":
            report_only_policies.append(name)

        is_enabled = state == "enabled"

        if "block" in controls and any(
            t in client_types
            for t in ("exchangeActiveSync", "other")
        ):
            if is_enabled:
                has_legacy_block = True

        if "mfa" in controls and users_cond.get("includeRoles"):
            if is_enabled:
                has_admin_mfa = True

        if "mfa" in controls and "riskLevel" in str(conditions):
            if is_enabled:
                has_risky_signin = True

        if is_enabled:
            excluded = users_cond.get("excludeUsers", [])
            if len(excluded) > 3:
                findings.append(Finding(
                    check_id="CA-005",
                    title=f"Broad exclusions in CA policy: {name}",
                    severity="medium",
                    description=(
                        f"Policy '{name}' excludes {len(excluded)} users, "
                        "which may weaken its effectiveness."
                    ),
                    evidence=f"Excluded user count: {len(excluded)}",
                    remediation=(
                        "Review exclusions and reduce to the minimum necessary. "
                        "Use groups for exclusion management."
                    ),
                ))

    if not has_legacy_block:
        findings.append(Finding(
            check_id="CA-001",
            title="Legacy authentication not blocked",
            severity="high",
            description=(
                "No enabled Conditional Access policy blocks legacy "
                "authentication protocols. Legacy auth bypasses MFA and "
                "is a common attack vector."
            ),
            evidence="No active policy with block control for legacy client types",
            remediation=(
                "Create a Conditional Access policy that blocks "
                "Exchange ActiveSync and other legacy client types for all users."
            ),
        ))

    if not has_admin_mfa:
        findings.append(Finding(
            check_id="CA-002",
            title="MFA not enforced for admin roles",
            severity="high",
            description=(
                "No enabled Conditional Access policy enforces MFA for "
                "admin roles. Report-only policies do not block access."
            ),
            evidence="Admin MFA policy missing or in report-only mode",
            remediation=(
                "Enable the existing report-only MFA policy for admin "
                "roles, or create a new enforced policy."
            ),
        ))

    if not has_risky_signin:
        findings.append(Finding(
            check_id="CA-003",
            title="No risky sign-in Conditional Access policy",
            severity="high",
            description=(
                "No Conditional Access policy addresses risky sign-ins. "
                "Without this, compromised credentials may go unblocked."
            ),
            evidence="No policy with risk-based conditions found",
            remediation=(
                "Create a Conditional Access policy requiring MFA or "
                "blocking access for medium and high risk sign-ins. "
                "Requires Entra ID P2 licensing."
            ),
        ))

    for name in report_only_policies:
        findings.append(Finding(
            check_id="CA-004",
            title=f"CA policy in report-only mode: {name}",
            severity="medium",
            description=(
                f"Policy '{name}' is in report-only mode and does not "
                "enforce its controls. It logs what would happen but "
                "does not block or require actions."
            ),
            evidence=f"Policy state: enabledForReportingButNotEnforced",
            remediation=(
                "Review the report-only insights in the sign-in logs. "
                "If the policy is not causing unacceptable impact, "
                "switch it to enabled."
            ),
        ))

    return CheckResult(
        check_name="Conditional Access",
        passed=len(findings) == 0,
        findings=findings,
    )

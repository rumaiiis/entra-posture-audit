"""Map findings to CIS, ISO 27001:2022, and NIST CSF 2.0 frameworks."""

from __future__ import annotations

from entra_posture_audit.models import Finding

COMPLIANCE_MAP: dict[str, dict[str, str]] = {
    "MFA-001": {
        "cis": "CIS 1.1.1 -- Ensure multifactor authentication is enabled for all users in administrative roles",
        "iso": "A.8.5 -- Secure authentication",
        "nist": "PR.AA-01 -- Identities and credentials are managed",
    },
    "MFA-002": {
        "cis": "CIS 1.1.2 -- Ensure multifactor authentication is enabled for all users",
        "iso": "A.8.5 -- Secure authentication",
        "nist": "PR.AA-01 -- Identities and credentials are managed",
    },
    "CA-001": {
        "cis": "CIS 1.1.6 -- Ensure that between two and four global admins are designated",
        "iso": "A.8.5 -- Secure authentication",
        "nist": "PR.AA-03 -- Users, services and hardware are authenticated",
    },
    "CA-002": {
        "cis": "CIS 1.1.1 -- Ensure multifactor authentication is enabled for all users in administrative roles",
        "iso": "A.8.2 -- Privileged access rights",
        "nist": "PR.AA-05 -- Access permissions and authorizations are managed",
    },
    "CA-003": {
        "cis": "CIS 1.2.1 -- Ensure Conditional Access policies are used to block legacy authentication",
        "iso": "A.8.5 -- Secure authentication",
        "nist": "PR.AA-03 -- Users, services and hardware are authenticated",
    },
    "CA-004": {
        "cis": "CIS 1.2 -- Conditional Access policies",
        "iso": "A.8.3 -- Information access restriction",
        "nist": "PR.AA-05 -- Access permissions and authorizations are managed",
    },
    "CA-005": {
        "cis": "CIS 1.2 -- Conditional Access policies",
        "iso": "A.8.3 -- Information access restriction",
        "nist": "PR.AA-05 -- Access permissions and authorizations are managed",
    },
    "PRIV-001": {
        "cis": "CIS 1.1.6 -- Ensure that between two and four global admins are designated",
        "iso": "A.8.2 -- Privileged access rights",
        "nist": "PR.AA-05 -- Access permissions and authorizations are managed",
    },
    "PRIV-002": {
        "cis": "CIS 1.1.4 -- Ensure administrative accounts use just-in-time access",
        "iso": "A.8.2 -- Privileged access rights",
        "nist": "PR.AA-05 -- Access permissions and authorizations are managed",
    },
    "GUEST-001": {
        "cis": "CIS 1.3 -- Guest user access",
        "iso": "A.6.1 -- Screening",
        "nist": "PR.AA-01 -- Identities and credentials are managed",
    },
    "GUEST-002": {
        "cis": "CIS 1.3.1 -- Ensure guest user access is restricted",
        "iso": "A.8.3 -- Information access restriction",
        "nist": "PR.AA-05 -- Access permissions and authorizations are managed",
    },
    "GUEST-003": {
        "cis": "CIS 1.3.1 -- Ensure guest user access is restricted",
        "iso": "A.8.3 -- Information access restriction",
        "nist": "PR.AA-05 -- Access permissions and authorizations are managed",
    },
    "APP-001": {
        "cis": "CIS 2.1 -- Application permissions",
        "iso": "A.8.3 -- Information access restriction",
        "nist": "PR.AA-05 -- Access permissions and authorizations are managed",
    },
    "APP-002": {
        "cis": "CIS 2.2 -- Application credential management",
        "iso": "A.8.5 -- Secure authentication",
        "nist": "PR.AA-02 -- Identities are proofed and bound to credentials",
    },
    "APP-003": {
        "cis": "CIS 2.2 -- Application credential management",
        "iso": "A.8.5 -- Secure authentication",
        "nist": "PR.AA-02 -- Identities are proofed and bound to credentials",
    },
    "PWD-001": {
        "cis": "CIS 1.1.3 -- Ensure security defaults are enabled or CA policies are in use",
        "iso": "A.8.5 -- Secure authentication",
        "nist": "PR.AA-03 -- Users, services and hardware are authenticated",
    },
    "PWD-002": {
        "cis": "CIS 1.1.5 -- Ensure self-service password reset is enabled",
        "iso": "A.8.5 -- Secure authentication",
        "nist": "PR.AA-01 -- Identities and credentials are managed",
    },
    "PWD-003": {
        "cis": "CIS 1.1.5 -- Ensure self-service password reset is enabled",
        "iso": "A.8.5 -- Secure authentication",
        "nist": "PR.AA-01 -- Identities and credentials are managed",
    },
    "CONSENT-001": {
        "cis": "CIS 2.3 -- User consent settings",
        "iso": "A.8.3 -- Information access restriction",
        "nist": "PR.AA-05 -- Access permissions and authorizations are managed",
    },
    "CONSENT-002": {
        "cis": "CIS 2.3 -- User consent settings",
        "iso": "A.8.3 -- Information access restriction",
        "nist": "PR.AA-05 -- Access permissions and authorizations are managed",
    },
    "CONSENT-003": {
        "cis": "CIS 2.3 -- User consent settings",
        "iso": "A.8.3 -- Information access restriction",
        "nist": "PR.AA-05 -- Access permissions and authorizations are managed",
    },
}


def enrich_finding(finding: Finding) -> Finding:
    """Add compliance references to a finding."""
    mapping = COMPLIANCE_MAP.get(finding.check_id, {})
    finding.cis_benchmark = mapping.get("cis")
    finding.iso_27001 = mapping.get("iso")
    finding.nist_csf = mapping.get("nist")
    return finding


def enrich_all(findings: list[Finding]) -> list[Finding]:
    """Add compliance references to all findings."""
    return [enrich_finding(f) for f in findings]

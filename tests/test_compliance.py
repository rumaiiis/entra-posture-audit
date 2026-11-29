"""Tests for compliance framework mapping."""

from entra_posture_audit.compliance import enrich_finding, enrich_all, COMPLIANCE_MAP
from entra_posture_audit.models import Finding


def test_enrich_known_check_id():
    finding = Finding(
        check_id="MFA-001",
        title="Test",
        severity="critical",
        description="Test",
        evidence="Test",
        remediation="Test",
    )
    enriched = enrich_finding(finding)
    assert enriched.cis_benchmark is not None
    assert "1.1.1" in enriched.cis_benchmark
    assert enriched.iso_27001 is not None
    assert enriched.nist_csf is not None


def test_enrich_unknown_check_id():
    finding = Finding(
        check_id="UNKNOWN-999",
        title="Test",
        severity="low",
        description="Test",
        evidence="Test",
        remediation="Test",
    )
    enriched = enrich_finding(finding)
    assert enriched.cis_benchmark is None
    assert enriched.iso_27001 is None
    assert enriched.nist_csf is None


def test_enrich_all_batch():
    findings = [
        Finding(check_id="MFA-001", title="A", severity="critical",
                description="", evidence="", remediation=""),
        Finding(check_id="PRIV-001", title="B", severity="high",
                description="", evidence="", remediation=""),
    ]
    enriched = enrich_all(findings)
    assert len(enriched) == 2
    assert enriched[0].cis_benchmark is not None
    assert enriched[1].cis_benchmark is not None


def test_all_check_ids_have_mapping():
    expected_ids = {
        "MFA-001", "MFA-002", "CA-001", "CA-002", "CA-003", "CA-004", "CA-005",
        "PRIV-001", "PRIV-002", "GUEST-001", "GUEST-002", "GUEST-003",
        "APP-001", "APP-002", "APP-003", "PWD-001", "PWD-002", "PWD-003",
        "CONSENT-001", "CONSENT-002", "CONSENT-003",
    }
    assert expected_ids == set(COMPLIANCE_MAP.keys())

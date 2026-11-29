"""Tests for MFA coverage checks."""

from entra_posture_audit.checks.mfa import check_mfa_coverage


def test_mfa_finds_admin_without_mfa(mock_client):
    result = check_mfa_coverage(mock_client)
    admin_finding = [f for f in result.findings if f.check_id == "MFA-001"]
    assert len(admin_finding) == 1
    assert admin_finding[0].severity == "critical"
    assert "admin03" in admin_finding[0].evidence


def test_mfa_finds_low_coverage(mock_client):
    result = check_mfa_coverage(mock_client)
    coverage_finding = [f for f in result.findings if f.check_id == "MFA-002"]
    assert len(coverage_finding) == 1
    assert coverage_finding[0].severity in ("high", "medium")


def test_mfa_check_fails(mock_client):
    result = check_mfa_coverage(mock_client)
    assert result.passed is False
    assert result.check_name == "MFA Coverage"


def test_mfa_counts_only_enabled_users(mock_client):
    result = check_mfa_coverage(mock_client)
    coverage = [f for f in result.findings if f.check_id == "MFA-002"]
    assert len(coverage) == 1
    assert "disabled" not in coverage[0].evidence.lower()

"""Tests for Conditional Access checks."""

from entra_posture_audit.checks.conditional_access import check_conditional_access


def test_ca_finds_report_only_policy(mock_client):
    result = check_conditional_access(mock_client)
    report_only = [f for f in result.findings if f.check_id == "CA-004"]
    assert len(report_only) == 1
    assert "report-only" in report_only[0].description.lower()


def test_ca_finds_missing_admin_mfa_enforcement(mock_client):
    result = check_conditional_access(mock_client)
    admin_mfa = [f for f in result.findings if f.check_id == "CA-002"]
    assert len(admin_mfa) == 1
    assert admin_mfa[0].severity == "high"


def test_ca_finds_missing_risky_signin_policy(mock_client):
    result = check_conditional_access(mock_client)
    risky = [f for f in result.findings if f.check_id == "CA-003"]
    assert len(risky) == 1


def test_ca_finds_broad_exclusions(mock_client):
    result = check_conditional_access(mock_client)
    exclusions = [f for f in result.findings if f.check_id == "CA-005"]
    assert len(exclusions) == 1
    assert "5" in exclusions[0].evidence


def test_ca_check_fails(mock_client):
    result = check_conditional_access(mock_client)
    assert result.passed is False

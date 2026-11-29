"""Tests for password and security settings checks."""

from entra_posture_audit.checks.password_settings import check_password_settings


def test_pwd_reports_security_defaults_off_with_ca(mock_client):
    result = check_password_settings(mock_client)
    sd_finding = [f for f in result.findings if f.check_id == "PWD-001"]
    assert len(sd_finding) == 1
    assert sd_finding[0].severity == "info"


def test_pwd_finds_partial_sspr(mock_client):
    result = check_password_settings(mock_client)
    sspr = [f for f in result.findings if f.check_id == "PWD-003"]
    assert len(sspr) == 1
    assert sspr[0].severity == "medium"


def test_pwd_check_has_findings(mock_client):
    result = check_password_settings(mock_client)
    assert len(result.findings) >= 1

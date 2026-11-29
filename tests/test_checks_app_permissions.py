"""Tests for application permission checks."""

from entra_posture_audit.checks.app_permissions import check_app_permissions


def test_app_finds_excessive_permissions(mock_client):
    result = check_app_permissions(mock_client)
    high_priv = [f for f in result.findings if f.check_id == "APP-001"]
    assert len(high_priv) == 1
    assert "Mail.ReadWrite" in high_priv[0].evidence


def test_app_finds_expiring_secret(mock_client):
    result = check_app_permissions(mock_client)
    expiring = [f for f in result.findings if f.check_id == "APP-002"]
    assert len(expiring) == 1
    assert "expiring" in expiring[0].title.lower()


def test_app_finds_expired_secret(mock_client):
    result = check_app_permissions(mock_client)
    expired = [f for f in result.findings if f.check_id == "APP-003"]
    assert len(expired) == 1
    assert "expired" in expired[0].title.lower()


def test_app_check_fails(mock_client):
    result = check_app_permissions(mock_client)
    assert result.passed is False

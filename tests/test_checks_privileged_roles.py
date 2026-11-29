"""Tests for privileged role checks."""

from entra_posture_audit.checks.privileged_roles import check_privileged_roles


def test_priv_finds_too_many_global_admins(mock_client):
    result = check_privileged_roles(mock_client)
    ga_finding = [f for f in result.findings if f.check_id == "PRIV-001"]
    assert len(ga_finding) == 1
    assert ga_finding[0].severity == "high"
    assert "3" in ga_finding[0].description


def test_priv_finds_permanent_assignments(mock_client):
    result = check_privileged_roles(mock_client)
    perm_finding = [f for f in result.findings if f.check_id == "PRIV-002"]
    assert len(perm_finding) == 1
    assert "permanent" in perm_finding[0].title.lower()


def test_priv_check_fails(mock_client):
    result = check_privileged_roles(mock_client)
    assert result.passed is False
    assert len(result.findings) >= 2

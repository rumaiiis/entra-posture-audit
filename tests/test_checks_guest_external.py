"""Tests for guest and external collaboration checks."""

from entra_posture_audit.checks.guest_external import check_guest_external


def test_guest_reports_guest_count(mock_client):
    result = check_guest_external(mock_client)
    guest_info = [f for f in result.findings if f.check_id == "GUEST-001"]
    assert len(guest_info) == 1
    assert "5" in guest_info[0].description


def test_guest_finds_permissive_invites(mock_client):
    result = check_guest_external(mock_client)
    invite_finding = [f for f in result.findings if f.check_id == "GUEST-002"]
    assert len(invite_finding) == 1
    assert invite_finding[0].severity == "medium"


def test_guest_finds_broad_guest_role(mock_client):
    result = check_guest_external(mock_client)
    role_finding = [f for f in result.findings if f.check_id == "GUEST-003"]
    assert len(role_finding) == 1

"""Shared fixtures for Entra ID posture audit tests."""

import pytest

from entra_posture_audit.mock_client import MockClient


@pytest.fixture
def mock_client() -> MockClient:
    """Return a MockClient instance with synthetic tenant data."""
    return MockClient()

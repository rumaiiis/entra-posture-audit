"""Authentication helpers for Microsoft Graph API."""

from __future__ import annotations

import logging
from typing import Optional

logger = logging.getLogger(__name__)

GRAPH_SCOPES = [
    "https://graph.microsoft.com/.default",
]

REQUIRED_PERMISSIONS = [
    "Directory.Read.All",
    "Policy.Read.All",
    "Application.Read.All",
    "AuditLog.Read.All",
    "Reports.Read.All",
    "User.Read.All",
    "Group.Read.All",
    "RoleManagement.Read.All",
]


def get_graph_token_device_code(tenant_id: str, client_id: str) -> str:
    """Acquire token via device-code flow (interactive)."""
    try:
        import msal
    except ImportError:
        raise RuntimeError(
            "msal package required for Azure auth. Install with: pip install msal"
        )

    authority = f"https://login.microsoftonline.com/{tenant_id}"
    app = msal.PublicClientApplication(client_id, authority=authority)

    flow = app.initiate_device_flow(scopes=GRAPH_SCOPES)
    if "user_code" not in flow:
        raise RuntimeError(f"Device code flow failed: {flow.get('error_description', 'unknown error')}")

    print(f"\nTo authenticate, open: {flow['verification_uri']}")
    print(f"Enter code: {flow['user_code']}\n")

    result = app.acquire_token_by_device_flow(flow)
    if "access_token" not in result:
        raise RuntimeError(
            f"Authentication failed: {result.get('error_description', 'unknown error')}"
        )

    logger.info("Authentication successful via device-code flow")
    return result["access_token"]


def get_graph_token_certificate(
    tenant_id: str,
    client_id: str,
    cert_path: str,
    cert_password: Optional[str] = None,
) -> str:
    """Acquire token via certificate-based client credentials."""
    try:
        import msal
    except ImportError:
        raise RuntimeError(
            "msal package required for Azure auth. Install with: pip install msal"
        )

    with open(cert_path, "rb") as f:
        cert_data = f.read()

    authority = f"https://login.microsoftonline.com/{tenant_id}"
    app = msal.ConfidentialClientApplication(
        client_id,
        authority=authority,
        client_credential={
            "private_key": cert_data,
            "passphrase": cert_password,
        },
    )

    result = app.acquire_token_for_client(scopes=GRAPH_SCOPES)
    if "access_token" not in result:
        raise RuntimeError(
            f"Certificate auth failed: {result.get('error_description', 'unknown error')}"
        )

    logger.info("Authentication successful via certificate")
    return result["access_token"]

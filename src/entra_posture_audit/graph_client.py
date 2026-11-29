"""Microsoft Graph API client for read-only Entra ID queries."""

from __future__ import annotations

import logging
from typing import Any

import requests

logger = logging.getLogger(__name__)

GRAPH_BASE = "https://graph.microsoft.com/v1.0"
GRAPH_BETA = "https://graph.microsoft.com/beta"


class GraphClient:
    """Read-only wrapper around Microsoft Graph REST API."""

    def __init__(self, token: str) -> None:
        self._session = requests.Session()
        self._session.headers.update({
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        })

    def _get(self, url: str) -> dict[str, Any]:
        """GET request with error handling."""
        try:
            resp = self._session.get(url, timeout=30)
            if resp.status_code == 403:
                logger.warning("Insufficient permissions for %s", url)
                return {"error": "insufficient_permissions", "value": []}
            if resp.status_code == 404:
                logger.warning("Endpoint not available: %s", url)
                return {"error": "not_found", "value": []}
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as e:
            logger.error("Graph API request failed: %s", e)
            return {"error": str(e), "value": []}

    def _get_all(self, url: str) -> list[dict[str, Any]]:
        """GET with pagination support."""
        results: list[dict[str, Any]] = []
        current_url: str | None = url
        while current_url:
            data = self._get(current_url)
            results.extend(data.get("value", []))
            current_url = data.get("@odata.nextLink")
        return results

    def get_organization(self) -> list[dict[str, Any]]:
        """Fetch tenant organization details."""
        return self._get_all(f"{GRAPH_BASE}/organization")

    def get_users(self) -> list[dict[str, Any]]:
        """Fetch all users with key properties."""
        select = "id,displayName,userPrincipalName,accountEnabled,userType"
        return self._get_all(f"{GRAPH_BASE}/users?$select={select}&$top=999")

    def get_auth_methods(self, user_id: str) -> list[dict[str, Any]]:
        """Fetch authentication methods for a specific user."""
        return self._get_all(
            f"{GRAPH_BASE}/users/{user_id}/authentication/methods"
        )

    def get_conditional_access_policies(self) -> list[dict[str, Any]]:
        """Fetch all Conditional Access policies."""
        return self._get_all(
            f"{GRAPH_BASE}/identity/conditionalAccess/policies"
        )

    def get_directory_roles(self) -> list[dict[str, Any]]:
        """Fetch activated directory roles with members."""
        return self._get_all(
            f"{GRAPH_BASE}/directoryRoles?$expand=members"
        )

    def get_role_assignments(self) -> list[dict[str, Any]]:
        """Fetch role assignments."""
        return self._get_all(
            f"{GRAPH_BASE}/roleManagement/directory/roleAssignments"
        )

    def get_role_definitions(self) -> list[dict[str, Any]]:
        """Fetch role definitions."""
        return self._get_all(
            f"{GRAPH_BASE}/roleManagement/directory/roleDefinitions"
        )

    def get_pim_eligible_assignments(self) -> list[dict[str, Any]]:
        """Fetch PIM-eligible role assignments."""
        return self._get_all(
            f"{GRAPH_BASE}/roleManagement/directory/roleEligibilitySchedules"
        )

    def get_applications(self) -> list[dict[str, Any]]:
        """Fetch registered applications."""
        select = "id,displayName,appId,requiredResourceAccess,passwordCredentials,keyCredentials"
        return self._get_all(f"{GRAPH_BASE}/applications?$select={select}")

    def get_service_principals(self) -> list[dict[str, Any]]:
        """Fetch service principals with granted permissions."""
        return self._get_all(
            f"{GRAPH_BASE}/servicePrincipals?$select=id,displayName,appId,oauth2PermissionGrants&$top=999"
        )

    def get_guest_users(self) -> list[dict[str, Any]]:
        """Fetch guest users."""
        return self._get_all(
            f"{GRAPH_BASE}/users?$filter=userType eq 'Guest'&$select=id,displayName,userPrincipalName,mail,createdDateTime"
        )

    def get_security_defaults(self) -> dict[str, Any]:
        """Fetch security defaults enforcement policy."""
        return self._get(
            f"{GRAPH_BASE}/policies/identitySecurityDefaultsEnforcementPolicy"
        )

    def get_authorization_policy(self) -> dict[str, Any]:
        """Fetch authorization policy (guest invite, consent settings)."""
        return self._get(f"{GRAPH_BASE}/policies/authorizationPolicy")

    def get_authentication_methods_policy(self) -> dict[str, Any]:
        """Fetch authentication methods policy (beta)."""
        return self._get(f"{GRAPH_BETA}/policies/authenticationMethodsPolicy")

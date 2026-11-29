"""Mock Graph client with synthetic tenant data for demo and testing."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


_NOW = datetime.now(timezone.utc)
_SOON = _NOW + timedelta(days=15)
_PAST = _NOW - timedelta(days=30)

TENANT_ID = "00000000-0000-0000-0000-000000000001"
TENANT_NAME = "Contoso Lab Corp"
DOMAIN = "contoso-lab.test"

GLOBAL_ADMIN_ROLE_ID = "role-global-admin-001"
USER_ADMIN_ROLE_ID = "role-user-admin-002"
SECURITY_READER_ROLE_ID = "role-security-reader-003"

_USERS_BASE: list[dict[str, Any]] = [
    {"id": f"user-{i:03d}", "displayName": f"Lab User {i:02d}",
     "userPrincipalName": f"labuser{i:02d}@{DOMAIN}",
     "accountEnabled": True, "userType": "Member"}
    for i in range(1, 21)
]
_USERS_BASE.extend([
    {"id": "user-admin-001", "displayName": "Lab Admin One",
     "userPrincipalName": f"admin01@{DOMAIN}",
     "accountEnabled": True, "userType": "Member"},
    {"id": "user-admin-002", "displayName": "Lab Admin Two",
     "userPrincipalName": f"admin02@{DOMAIN}",
     "accountEnabled": True, "userType": "Member"},
    {"id": "user-admin-003", "displayName": "Lab Admin Three",
     "userPrincipalName": f"admin03@{DOMAIN}",
     "accountEnabled": True, "userType": "Member"},
    {"id": "user-disabled-001", "displayName": "Former Employee",
     "userPrincipalName": f"former01@{DOMAIN}",
     "accountEnabled": False, "userType": "Member"},
    {"id": "user-disabled-002", "displayName": "Inactive Account",
     "userPrincipalName": f"inactive01@{DOMAIN}",
     "accountEnabled": False, "userType": "Member"},
])

_GUEST_USERS: list[dict[str, Any]] = [
    {"id": f"guest-{i:03d}", "displayName": f"External Partner {i}",
     "userPrincipalName": f"partner{i}_extpartner.test#EXT#@{DOMAIN}",
     "mail": f"partner{i}@extpartner.test",
     "createdDateTime": _iso(_NOW - timedelta(days=90 + i * 10))}
    for i in range(1, 6)
]

_MFA_METHODS_BY_USER: dict[str, list[dict[str, Any]]] = {}
for u in _USERS_BASE:
    uid = u["id"]
    if not u["accountEnabled"]:
        _MFA_METHODS_BY_USER[uid] = [
            {"@odata.type": "#microsoft.graph.passwordAuthenticationMethod", "id": "pw-1"}
        ]
    elif uid == "user-admin-003":
        # Admin without MFA -- critical finding
        _MFA_METHODS_BY_USER[uid] = [
            {"@odata.type": "#microsoft.graph.passwordAuthenticationMethod", "id": "pw-1"}
        ]
    elif uid in ("user-001", "user-002", "user-003", "user-004",
                  "user-005", "user-006", "user-007"):
        # Regular users without MFA
        _MFA_METHODS_BY_USER[uid] = [
            {"@odata.type": "#microsoft.graph.passwordAuthenticationMethod", "id": "pw-1"}
        ]
    else:
        _MFA_METHODS_BY_USER[uid] = [
            {"@odata.type": "#microsoft.graph.passwordAuthenticationMethod", "id": "pw-1"},
            {"@odata.type": "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod",
             "id": "mfa-1"},
        ]

_CA_POLICIES: list[dict[str, Any]] = [
    {
        "id": "ca-001",
        "displayName": "Block Legacy Authentication",
        "state": "enabled",
        "conditions": {
            "clientAppTypes": ["exchangeActiveSync", "other"],
            "users": {"includeUsers": ["All"]},
        },
        "grantControls": {"builtInControls": ["block"]},
    },
    {
        "id": "ca-002",
        "displayName": "Require MFA for Admins",
        "state": "enabledForReportingButNotEnforced",
        "conditions": {
            "clientAppTypes": ["all"],
            "users": {
                "includeRoles": [GLOBAL_ADMIN_ROLE_ID, USER_ADMIN_ROLE_ID],
            },
        },
        "grantControls": {"builtInControls": ["mfa"]},
    },
    {
        "id": "ca-003",
        "displayName": "Require compliant device for all users",
        "state": "enabled",
        "conditions": {
            "clientAppTypes": ["all"],
            "users": {
                "includeUsers": ["All"],
                "excludeUsers": ["guest-001", "guest-002", "guest-003", "guest-004", "guest-005"],
            },
        },
        "grantControls": {"builtInControls": ["compliantDevice"]},
    },
]

_DIRECTORY_ROLES: list[dict[str, Any]] = [
    {
        "id": GLOBAL_ADMIN_ROLE_ID,
        "displayName": "Global Administrator",
        "roleTemplateId": "62e90394-69f5-4237-9190-012177145e10",
        "members": [
            {"id": "user-admin-001", "displayName": "Lab Admin One",
             "userPrincipalName": f"admin01@{DOMAIN}"},
            {"id": "user-admin-002", "displayName": "Lab Admin Two",
             "userPrincipalName": f"admin02@{DOMAIN}"},
            {"id": "user-admin-003", "displayName": "Lab Admin Three",
             "userPrincipalName": f"admin03@{DOMAIN}"},
        ],
    },
    {
        "id": USER_ADMIN_ROLE_ID,
        "displayName": "User Administrator",
        "roleTemplateId": "fe930be7-5e62-47db-91af-98c3a49a38b1",
        "members": [
            {"id": "user-admin-001", "displayName": "Lab Admin One",
             "userPrincipalName": f"admin01@{DOMAIN}"},
        ],
    },
    {
        "id": SECURITY_READER_ROLE_ID,
        "displayName": "Security Reader",
        "roleTemplateId": "5d6b6bb7-de71-4623-b4af-96380a352509",
        "members": [
            {"id": "user-010", "displayName": "Lab User 10",
             "userPrincipalName": f"labuser10@{DOMAIN}"},
        ],
    },
]

_ROLE_DEFINITIONS: list[dict[str, Any]] = [
    {"id": GLOBAL_ADMIN_ROLE_ID, "displayName": "Global Administrator",
     "templateId": "62e90394-69f5-4237-9190-012177145e10"},
    {"id": USER_ADMIN_ROLE_ID, "displayName": "User Administrator",
     "templateId": "fe930be7-5e62-47db-91af-98c3a49a38b1"},
    {"id": SECURITY_READER_ROLE_ID, "displayName": "Security Reader",
     "templateId": "5d6b6bb7-de71-4623-b4af-96380a352509"},
]

_ROLE_ASSIGNMENTS: list[dict[str, Any]] = [
    {"id": "ra-001", "principalId": "user-admin-001",
     "roleDefinitionId": GLOBAL_ADMIN_ROLE_ID, "directoryScopeId": "/"},
    {"id": "ra-002", "principalId": "user-admin-002",
     "roleDefinitionId": GLOBAL_ADMIN_ROLE_ID, "directoryScopeId": "/"},
    {"id": "ra-003", "principalId": "user-admin-003",
     "roleDefinitionId": GLOBAL_ADMIN_ROLE_ID, "directoryScopeId": "/"},
    {"id": "ra-004", "principalId": "user-admin-001",
     "roleDefinitionId": USER_ADMIN_ROLE_ID, "directoryScopeId": "/"},
]

_PIM_ELIGIBLE: list[dict[str, Any]] = [
    {"id": "pim-001", "principalId": "user-010",
     "roleDefinitionId": SECURITY_READER_ROLE_ID, "directoryScopeId": "/",
     "scheduleInfo": {"startDateTime": _iso(_NOW - timedelta(days=60)),
                      "expiration": {"type": "afterDateTime",
                                     "endDateTime": _iso(_NOW + timedelta(days=300))}}},
]

_APPLICATIONS: list[dict[str, Any]] = [
    {
        "id": "app-001",
        "displayName": "Lab Reporting Tool",
        "appId": "11111111-1111-1111-1111-111111111111",
        "requiredResourceAccess": [
            {
                "resourceAppId": "00000003-0000-0000-c000-000000000000",
                "resourceAccess": [
                    {"id": "perm-mail-rw", "type": "Role"},
                    {"id": "perm-files-rw", "type": "Role"},
                ],
            }
        ],
        "passwordCredentials": [
            {"keyId": "secret-001", "displayName": "Production Secret",
             "endDateTime": _iso(_SOON)},
        ],
        "keyCredentials": [],
        "_resolvedPermissions": ["Mail.ReadWrite", "Files.ReadWrite.All"],
    },
    {
        "id": "app-002",
        "displayName": "Lab Monitoring App",
        "appId": "22222222-2222-2222-2222-222222222222",
        "requiredResourceAccess": [
            {
                "resourceAppId": "00000003-0000-0000-c000-000000000000",
                "resourceAccess": [
                    {"id": "perm-user-read", "type": "Role"},
                ],
            }
        ],
        "passwordCredentials": [
            {"keyId": "secret-002", "displayName": "Old Secret",
             "endDateTime": _iso(_PAST)},
        ],
        "keyCredentials": [],
        "_resolvedPermissions": ["User.Read.All"],
    },
]

_SERVICE_PRINCIPALS: list[dict[str, Any]] = [
    {"id": "sp-001", "displayName": "Lab Reporting Tool",
     "appId": "11111111-1111-1111-1111-111111111111"},
    {"id": "sp-002", "displayName": "Lab Monitoring App",
     "appId": "22222222-2222-2222-2222-222222222222"},
]

_ORGANIZATION: list[dict[str, Any]] = [
    {
        "id": TENANT_ID,
        "displayName": TENANT_NAME,
        "verifiedDomains": [
            {"name": DOMAIN, "isDefault": True, "isInitial": False},
            {"name": f"contoso-lab.onmicrosoft.com", "isDefault": False, "isInitial": True},
        ],
    }
]


class MockClient:
    """Drop-in replacement for GraphClient using synthetic data."""

    def get_organization(self) -> list[dict[str, Any]]:
        return list(_ORGANIZATION)

    def get_users(self) -> list[dict[str, Any]]:
        return list(_USERS_BASE)

    def get_auth_methods(self, user_id: str) -> list[dict[str, Any]]:
        return list(_MFA_METHODS_BY_USER.get(user_id, []))

    def get_conditional_access_policies(self) -> list[dict[str, Any]]:
        return list(_CA_POLICIES)

    def get_directory_roles(self) -> list[dict[str, Any]]:
        return list(_DIRECTORY_ROLES)

    def get_role_assignments(self) -> list[dict[str, Any]]:
        return list(_ROLE_ASSIGNMENTS)

    def get_role_definitions(self) -> list[dict[str, Any]]:
        return list(_ROLE_DEFINITIONS)

    def get_pim_eligible_assignments(self) -> list[dict[str, Any]]:
        return list(_PIM_ELIGIBLE)

    def get_applications(self) -> list[dict[str, Any]]:
        return list(_APPLICATIONS)

    def get_service_principals(self) -> list[dict[str, Any]]:
        return list(_SERVICE_PRINCIPALS)

    def get_guest_users(self) -> list[dict[str, Any]]:
        return list(_GUEST_USERS)

    def get_security_defaults(self) -> dict[str, Any]:
        return {"isEnabled": False, "id": "sd-001"}

    def get_authorization_policy(self) -> dict[str, Any]:
        return {
            "id": "authzPolicy",
            "allowInvitesFrom": "everyone",
            "guestUserRoleId": "10dae51f-b6af-4016-8d66-8c2a99b929b3",
            "defaultUserRolePermissions": {
                "allowedToCreateApps": True,
                "permissionGrantPoliciesAssigned": [
                    "managePermissionGrantsForSelf.microsoft-user-default-low"
                ],
            },
        }

    def get_authentication_methods_policy(self) -> dict[str, Any]:
        return {
            "registrationEnforcement": {
                "authenticationMethodsRegistrationCampaign": {
                    "state": "default",
                }
            },
            "selfServicePasswordReset": {
                "isEnabled": True,
                "includedGroups": ["group-partial-001"],
            },
        }

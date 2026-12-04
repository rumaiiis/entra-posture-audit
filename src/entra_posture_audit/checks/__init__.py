"""Audit check modules for Entra ID posture assessment."""

from entra_posture_audit.checks.mfa import check_mfa_coverage
from entra_posture_audit.checks.conditional_access import check_conditional_access
from entra_posture_audit.checks.ca_gap_analysis import check_ca_gap_analysis
from entra_posture_audit.checks.privileged_roles import check_privileged_roles
from entra_posture_audit.checks.pim_audit import check_pim
from entra_posture_audit.checks.guest_external import check_guest_external
from entra_posture_audit.checks.app_permissions import check_app_permissions
from entra_posture_audit.checks.password_settings import check_password_settings
from entra_posture_audit.checks.user_consent import check_user_consent

ALL_CHECKS = [
    check_mfa_coverage,
    check_conditional_access,
    check_ca_gap_analysis,
    check_privileged_roles,
    check_pim,
    check_guest_external,
    check_app_permissions,
    check_password_settings,
    check_user_consent,
]

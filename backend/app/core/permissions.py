"""
Role-Based Access Control (RBAC) and Permissions for SentinelScope
Defines roles, fine-grained capabilities, and authorization matrix.
"""
from typing import Set, Dict
from shared.enums import UserRole


class Permission:
    # Users
    USERS_MANAGE = "users:manage"
    USERS_VIEW = "users:view"

    # Projects
    PROJECTS_MANAGE = "projects:manage"
    PROJECTS_CREATE = "projects:create"
    PROJECTS_VIEW = "projects:view"

    # Targets
    TARGETS_MANAGE = "targets:manage"
    TARGETS_CONFIGURE = "targets:configure"
    TARGETS_VIEW = "targets:view"

    # Assessments
    ASSESSMENTS_START = "assessments:start"
    ASSESSMENTS_RUN = "assessments:run"
    ASSESSMENTS_CANCEL = "assessments:cancel"
    ASSESSMENTS_VIEW = "assessments:view"

    # Findings
    FINDINGS_VIEW = "findings:view"
    FINDINGS_VALIDATE = "findings:validate"
    REMEDIATION_UPDATE = "remediation:update"

    # Evidence
    EVIDENCE_VIEW = "evidence:view"

    # Retests
    RETEST_APPROVE = "retest:approve"
    RETEST_REQUEST = "retest:request"

    # Reports
    REPORTS_GENERATE = "reports:generate"
    REPORTS_VIEW = "reports:view"

    # Settings
    SETTINGS_MANAGE = "settings:manage"


# Role to Permissions Mapping
ROLE_PERMISSIONS: Dict[str, Set[str]] = {
    UserRole.ADMIN.value: {
        Permission.USERS_MANAGE,
        Permission.USERS_VIEW,
        Permission.PROJECTS_MANAGE,
        Permission.PROJECTS_CREATE,
        Permission.PROJECTS_VIEW,
        Permission.TARGETS_MANAGE,
        Permission.TARGETS_CONFIGURE,
        Permission.TARGETS_VIEW,
        Permission.ASSESSMENTS_START,
        Permission.ASSESSMENTS_RUN,
        Permission.ASSESSMENTS_CANCEL,
        Permission.ASSESSMENTS_VIEW,
        Permission.FINDINGS_VIEW,
        Permission.FINDINGS_VALIDATE,
        Permission.REMEDIATION_UPDATE,
        Permission.EVIDENCE_VIEW,
        Permission.RETEST_APPROVE,
        Permission.RETEST_REQUEST,
        Permission.REPORTS_GENERATE,
        Permission.REPORTS_VIEW,
        Permission.SETTINGS_MANAGE,
    },
    UserRole.SECURITY_ANALYST.value: {
        Permission.PROJECTS_CREATE,
        Permission.PROJECTS_VIEW,
        Permission.TARGETS_CONFIGURE,
        Permission.TARGETS_VIEW,
        Permission.ASSESSMENTS_RUN,
        Permission.ASSESSMENTS_START,
        Permission.ASSESSMENTS_CANCEL,
        Permission.ASSESSMENTS_VIEW,
        Permission.FINDINGS_VALIDATE,
        Permission.FINDINGS_VIEW,
        Permission.REMEDIATION_UPDATE,
        Permission.REPORTS_GENERATE,
        Permission.REPORTS_VIEW,
        Permission.RETEST_APPROVE,
        Permission.RETEST_REQUEST,
        Permission.EVIDENCE_VIEW,
    },
    UserRole.DEVELOPER.value: {
        Permission.FINDINGS_VIEW,
        Permission.REMEDIATION_UPDATE,
        Permission.EVIDENCE_VIEW,
        Permission.RETEST_REQUEST,
        Permission.PROJECTS_VIEW,
        Permission.TARGETS_VIEW,
        Permission.ASSESSMENTS_VIEW,
        Permission.REPORTS_VIEW,
    },
    UserRole.VIEWER.value: {
        Permission.PROJECTS_VIEW,
        Permission.TARGETS_VIEW,
        Permission.ASSESSMENTS_VIEW,
        Permission.FINDINGS_VIEW,
        Permission.REPORTS_VIEW,
        Permission.EVIDENCE_VIEW,
    },
}


def normalize_role(role_str: str) -> str:
    """Normalizes role strings, mapping legacy AUDITOR to SECURITY_ANALYST."""
    r = role_str.upper().strip()
    if r == "AUDITOR":
        return UserRole.SECURITY_ANALYST.value
    return r


def has_permission(user_role: str, permission: str) -> bool:
    """Checks if a user role has the specified permission."""
    role_norm = normalize_role(user_role)
    perms = ROLE_PERMISSIONS.get(role_norm, set())
    return permission in perms


def has_role(user_role: str, *allowed_roles: str) -> bool:
    """Checks if user role matches one of allowed roles."""
    role_norm = normalize_role(user_role)
    allowed_norm = [normalize_role(r) for r in allowed_roles]
    return role_norm in allowed_norm

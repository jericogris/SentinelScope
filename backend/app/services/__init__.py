"""
SentinelScope Service Layer Export
"""
from backend.app.services.audit_service import log_audit_event, list_audit_events
from backend.app.services.user_service import (
    create_user,
    get_user,
    get_user_by_email,
    authenticate_user,
    list_users,
    update_user,
)
from backend.app.services.project_service import (
    create_project,
    get_project,
    list_projects,
    update_project,
    delete_project,
)
from backend.app.services.target_service import (
    create_target,
    get_target,
    list_targets,
    update_target,
    delete_target,
    validate_target_url_and_scope,
)
from backend.app.services.endpoint_service import (
    register_endpoint,
    get_endpoint,
    list_endpoints,
)
from backend.app.services.assessment_service import (
    create_assessment,
    get_assessment,
    list_assessments,
    update_assessment_status,
)
from backend.app.services.finding_service import (
    create_finding,
    get_finding,
    list_findings,
    update_remediation,
)
from backend.app.services.evidence_service import (
    create_evidence,
    get_evidence,
    list_evidence_for_finding,
)
from backend.app.services.retest_service import (
    record_retest,
    list_retests_for_finding,
)

__all__ = [
    "log_audit_event",
    "list_audit_events",
    "create_user",
    "get_user",
    "get_user_by_email",
    "authenticate_user",
    "list_users",
    "update_user",
    "create_project",
    "get_project",
    "list_projects",
    "update_project",
    "delete_project",
    "create_target",
    "get_target",
    "list_targets",
    "update_target",
    "delete_target",
    "validate_target_url_and_scope",
    "register_endpoint",
    "get_endpoint",
    "list_endpoints",
    "create_assessment",
    "get_assessment",
    "list_assessments",
    "update_assessment_status",
    "create_finding",
    "get_finding",
    "list_findings",
    "update_remediation",
    "create_evidence",
    "get_evidence",
    "list_evidence_for_finding",
    "record_retest",
    "list_retests_for_finding",
]

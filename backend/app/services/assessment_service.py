"""
Assessment Service
Enforces strict target authorization, domain scoping, and ownership before launching security assessments.
Prevents scans against arbitrary or unverified internet targets.
"""
from typing import Optional, List, Dict, Any
from datetime import datetime, timezone
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from fastapi import HTTPException, status
from backend.app.models.assessment import Assessment
from backend.app.models.target import Target
from backend.app.models.project import Project
from backend.app.schemas.assessment import AssessmentCreate
from backend.app.core.security import validate_target_scope, check_project_ownership
from backend.app.services.audit_service import log_audit_event
from shared.enums import AssessmentStatus, AssessmentProfile, TargetAuthorizationStatus


async def create_assessment(
    db: AsyncSession,
    payload: AssessmentCreate,
    user_id: Optional[str] = None,
    user_role: str = "DEVELOPER",
    actor: str = "system"
) -> Assessment:
    """
    Launches a new security assessment against an authorized target.
    CRITICAL SECURITY CHECKS:
    1. Target must exist.
    2. Target authorization must be confirmed (cannot scan arbitrary internet targets).
    3. Target base_url must match allowed_domains.
    4. Project ownership is verified if associated.
    """
    target_res = await db.execute(select(Target).where(Target.id == payload.target_id))
    target = target_res.scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")

    # 1. Enforce target authorization confirmation
    if not target.authorization_confirmed or target.authorization_status == TargetAuthorizationStatus.REVOKED.value:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Assessment rejected: Target authorization has not been confirmed or has been revoked."
        )

    # 2. Strict Scope enforcement: ensure target base_url is in authorized domain scope
    if not validate_target_scope(target.base_url, target.allowed_domains):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Scope violation: Target '{target.base_url}' is not in allowed domains {target.allowed_domains}."
        )

    # 3. Project ownership enforcement
    project_id = payload.project_id or target.project_id
    if project_id and user_id and user_role.upper() != "ADMIN":
        proj_res = await db.execute(select(Project).where(Project.id == project_id))
        proj = proj_res.scalar_one_or_none()
        if proj and not check_project_ownership(proj.owner_id, user_id, user_role):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: You do not own the project associated with this target."
            )

    profile_val = payload.profile.value if hasattr(payload.profile, "value") else str(payload.profile)
    config = dict(payload.configuration or {})
    config["profile"] = profile_val

    scope_record = {
        "base_url": target.base_url,
        "target_url": target.target_url,
        "environment": target.environment,
        "allowed_domains": target.allowed_domains,
        "url_prefixes": target.url_prefixes,
        "excluded_paths": target.excluded_paths,
        "profile": profile_val,
        "assessment_scope": target.assessment_scope,
    }
    auth_state = {
        "authorized": True,
        "target_id": target.id,
        "environment": target.environment,
        "authorization_status": target.authorization_status,
        "user_role": user_role,
        "started_by": user_id,
    }

    assessment = Assessment(
        target_id=target.id,
        project_id=project_id,
        started_by=user_id,
        profile=profile_val,
        status=AssessmentStatus.PENDING.value,
        configuration=config,
        scope=scope_record,
        authorization_state=auth_state,
        findings_count={"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0},
    )
    db.add(assessment)
    await db.flush()

    await log_audit_event(
        db=db,
        action="ASSESSMENT_STARTED",
        user_id=user_id,
        target=target.name,
        target_id=target.id,
        assessment_id=assessment.id,
        actor=actor,
        details={
            "assessment_id": assessment.id,
            "target_url": target.base_url,
            "profile": profile_val,
            "configuration": config
        }
    )
    return assessment


async def get_assessment(db: AsyncSession, assessment_id: str) -> Optional[Assessment]:
    """Retrieves assessment details by ID."""
    result = await db.execute(select(Assessment).where(Assessment.id == assessment_id))
    return result.scalar_one_or_none()


async def list_assessments(
    db: AsyncSession,
    target_id: Optional[str] = None,
    project_id: Optional[str] = None,
    skip: int = 0,
    limit: int = 100
) -> List[Assessment]:
    """Lists assessments, optionally filtered by target_id or project_id."""
    query = select(Assessment).order_by(Assessment.created_at.desc()).offset(skip).limit(limit)
    if target_id:
        query = query.where(Assessment.target_id == target_id)
    if project_id:
        query = query.where(Assessment.project_id == project_id)
    result = await db.execute(query)
    return list(result.scalars().all())


async def update_assessment_status(
    db: AsyncSession,
    assessment_id: str,
    status_str: str,
    error_message: Optional[str] = None,
    surface_data: Optional[Dict[str, Any]] = None,
    findings_count: Optional[Dict[str, int]] = None,
) -> Assessment:
    """Updates assessment status and completion metrics."""
    result = await db.execute(select(Assessment).where(Assessment.id == assessment_id))
    assessment = result.scalar_one_or_none()
    if not assessment:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")

    assessment.status = status_str
    now = datetime.now(timezone.utc)
    if status_str == AssessmentStatus.RUNNING.value and not assessment.started_at:
        assessment.started_at = now
    elif status_str in (AssessmentStatus.COMPLETED.value, AssessmentStatus.FAILED.value, AssessmentStatus.CANCELLED.value):
        assessment.completed_at = now

    if error_message is not None:
        assessment.error_message = error_message
    if surface_data is not None:
        assessment.surface_data = surface_data
    if findings_count is not None:
        assessment.findings_count = findings_count

    return assessment

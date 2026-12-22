from typing import List, Optional
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from backend.app.core.database import get_db
from backend.app.models.target import Target
from backend.app.models.assessment import Assessment
from backend.app.models.user import User
from backend.app.models.audit_log import AuditLog
from backend.app.schemas.assessment import (
    AssessmentCreate,
    AssessmentApproveRequest,
    AssessmentResponse,
)
from backend.app.workers.dispatcher import dispatch_assessment
from backend.app.core.deps import require_permission
from backend.app.core.permissions import Permission
from shared.enums import AssessmentStatus, AssessmentProfile
from assessment_engine.core.target_scope_validator import (
    TargetScopeValidator,
    TargetScopeValidationError,
)

router = APIRouter()


@router.post("/assessments", response_model=AssessmentResponse, status_code=status.HTTP_201_CREATED, tags=["Assessments"])
async def start_assessment(
    payload: AssessmentCreate,
    current_user: User = Depends(require_permission(Permission.ASSESSMENTS_START)),
    db: AsyncSession = Depends(get_db)
):
    """
    Launch a new security assessment against an authorized target.
    Requires ADMIN or SECURITY_ANALYST role.
    TargetScopeValidator enforces all 7 pre-assessment verification checks.
    Passes through the approval gate (READY_FOR_ASSESSMENT -> APPROVED -> RUNNING).
    """
    # 1. Target lookup
    result = await db.execute(select(Target).where(Target.id == payload.target_id))
    target = result.scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")

    profile_val = payload.profile.value if hasattr(payload.profile, "value") else str(payload.profile)

    # 2. Strict TargetScopeValidator: verify all 7 pre-assessment checks
    validator = TargetScopeValidator()
    try:
        receipt = validator.validate(
            target=target,
            user=current_user,
            assessment_mode=profile_val,
            target_url=target.base_url,
        )
    except TargetScopeValidationError as e:
        status_code = status.HTTP_403_FORBIDDEN if e.check_number == 2 else status.HTTP_400_BAD_REQUEST
        raise HTTPException(status_code=status_code, detail=str(e))

    now = datetime.now(timezone.utc)
    config = dict(payload.configuration or {})
    config["profile"] = profile_val

    # Construct immutable scope record for this assessment
    scope_record = {
        "base_url": target.base_url,
        "target_url": target.target_url,
        "environment": target.environment,
        "allowed_domains": target.allowed_domains,
        "url_prefixes": target.url_prefixes,
        "excluded_paths": target.excluded_paths,
        "assessment_mode": profile_val,
        "assessment_scope": target.assessment_scope,
    }

    # Gate decision
    if payload.auto_approve:
        initial_status = AssessmentStatus.INITIALIZING.value
        receipt["approval_gate"] = {
            "state": AssessmentStatus.APPROVED.value,
            "approved_by": current_user.id,
            "approver_email": current_user.email,
            "approved_at": now.isoformat(),
            "auto_approved": True,
        }
    else:
        initial_status = AssessmentStatus.QUEUED.value
        receipt["approval_gate"] = {
            "state": AssessmentStatus.READY_FOR_ASSESSMENT.value,
            "gated_at": now.isoformat(),
            "auto_approved": False,
        }

    assessment = Assessment(
        target_id=target.id,
        project_id=payload.project_id or target.project_id,
        started_by=current_user.id,
        profile=profile_val,
        status=initial_status,
        started_at=now if payload.auto_approve else None,
        configuration=config,
        scope=scope_record,
        authorization_state=receipt,
        findings_count={"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0},
    )

    db.add(assessment)
    await db.flush()

    audit = AuditLog(
        action="ASSESSMENT_STARTED" if payload.auto_approve else "ASSESSMENT_QUEUED_FOR_APPROVAL",
        user_id=current_user.id,
        target_id=target.id,
        assessment_id=assessment.id,
        actor=current_user.email,
        details={
            "profile": profile_val,
            "launched_by": current_user.email,
            "status": initial_status,
            "target_url": target.base_url,
            "checks_verified": len(receipt.get("checks_verified", [])),
        }
    )
    db.add(audit)
    await db.commit()
    await db.refresh(assessment)

    # If auto-approved, dispatch background execution
    if payload.auto_approve:
        dispatch_assessment(assessment.id)

    return assessment


@router.post("/assessments/{assessment_id}/approve", response_model=AssessmentResponse, tags=["Assessments"])
async def approve_assessment(
    assessment_id: str,
    payload: Optional[AssessmentApproveRequest] = None,
    current_user: User = Depends(require_permission(Permission.ASSESSMENTS_START)),
    db: AsyncSession = Depends(get_db)
):
    """
    Explicit Assessment Approval Gate.
    Transitions status from READY_FOR_ASSESSMENT to APPROVED and dispatches execution.
    Re-verifies scope and target authorization before approval.
    """
    result = await db.execute(select(Assessment).where(Assessment.id == assessment_id))
    assessment = result.scalar_one_or_none()
    if not assessment:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")

    if assessment.status not in (AssessmentStatus.READY_FOR_ASSESSMENT.value, AssessmentStatus.QUEUED.value):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Assessment cannot be approved from status '{assessment.status}'. Expected 'QUEUED'."
        )

    # Fetch target and re-validate scope before granting approval
    t_result = await db.execute(select(Target).where(Target.id == assessment.target_id))
    target = t_result.scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Associated target not found.")

    validator = TargetScopeValidator()
    try:
        receipt = validator.validate(
            target=target,
            user=current_user,
            assessment_mode=assessment.profile,
            target_url=target.base_url,
        )
    except TargetScopeValidationError as e:
        status_code = status.HTTP_403_FORBIDDEN if e.check_number == 2 else status.HTTP_400_BAD_REQUEST
        raise HTTPException(status_code=status_code, detail=f"Approval gate rejected: {str(e)}")

    now = datetime.now(timezone.utc)
    updated_auth_state = dict(assessment.authorization_state or {})
    updated_auth_state["approval_gate"] = {
        "state": AssessmentStatus.APPROVED.value,
        "approved_by": current_user.id,
        "approver_email": current_user.email,
        "approved_at": now.isoformat(),
        "notes": payload.notes if payload else None,
    }
    updated_auth_state["revalidation"] = receipt

    assessment.status = AssessmentStatus.INITIALIZING.value
    assessment.started_at = now
    assessment.authorization_state = updated_auth_state

    audit = AuditLog(
        action="ASSESSMENT_APPROVED",
        user_id=current_user.id,
        target_id=target.id,
        assessment_id=assessment.id,
        actor=current_user.email,
        details={
            "approved_by": current_user.email,
            "status": AssessmentStatus.APPROVED.value,
            "notes": payload.notes if payload else None,
        }
    )
    db.add(audit)
    await db.commit()
    await db.refresh(assessment)

    # Dispatch assessment execution
    dispatch_assessment(assessment.id)

    return assessment


@router.get("/assessments", response_model=List[AssessmentResponse], tags=["Assessments"])
async def list_assessments(
    target_id: Optional[str] = None,
    current_user: User = Depends(require_permission(Permission.ASSESSMENTS_VIEW)),
    db: AsyncSession = Depends(get_db)
):
    """List all assessments, optionally filtered by target_id."""
    query = select(Assessment).order_by(Assessment.created_at.desc())
    if target_id:
        query = query.where(Assessment.target_id == target_id)
    result = await db.execute(query)
    return result.scalars().all()


@router.get("/assessments/{assessment_id}", response_model=AssessmentResponse, tags=["Assessments"])
async def get_assessment(
    assessment_id: str,
    current_user: User = Depends(require_permission(Permission.ASSESSMENTS_VIEW)),
    db: AsyncSession = Depends(get_db)
):
    """Get assessment status and summary."""
    result = await db.execute(select(Assessment).where(Assessment.id == assessment_id))
    assessment = result.scalar_one_or_none()
    if not assessment:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")
    return assessment


@router.post("/assessments/{assessment_id}/cancel", response_model=AssessmentResponse, tags=["Assessments"])
async def cancel_assessment(
    assessment_id: str,
    current_user: User = Depends(require_permission(Permission.ASSESSMENTS_CANCEL)),
    db: AsyncSession = Depends(get_db)
):
    """Cancel a pending, gated, or running assessment. Requires ADMIN or SECURITY_ANALYST role."""
    result = await db.execute(select(Assessment).where(Assessment.id == assessment_id))
    assessment = result.scalar_one_or_none()
    if not assessment:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")

    if assessment.status in (AssessmentStatus.COMPLETED.value, AssessmentStatus.FAILED.value):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Assessment is already completed.")

    assessment.status = AssessmentStatus.CANCELLED.value
    audit = AuditLog(
        action="ASSESSMENT_CANCELLED",
        user_id=current_user.id,
        assessment_id=assessment.id,
        actor=current_user.email
    )
    db.add(audit)
    await db.commit()
    await db.refresh(assessment)
    return assessment

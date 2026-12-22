"""
Retest Service
Tracks automated verification and re-test runs for security findings.
"""
from typing import Optional, List
from datetime import datetime, timezone
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from fastapi import HTTPException, status
from backend.app.models.retest import Retest
from backend.app.models.finding import Finding
from backend.app.schemas.retest import RetestCreate
from backend.app.services.audit_service import log_audit_event
from shared.enums import RemediationStatus


async def record_retest(
    db: AsyncSession,
    payload: RetestCreate,
    user_id: Optional[str] = None,
    actor: str = "system"
) -> Retest:
    """
    Records a verification re-test for a finding.
    If the current_status indicates successful remediation, updates the finding status to RESOLVED.
    """
    finding_res = await db.execute(select(Finding).where(Finding.id == payload.finding_id))
    finding = finding_res.scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    retest = Retest(
        finding_id=finding.id,
        previous_status=payload.previous_status,
        current_status=payload.current_status,
        notes=payload.notes,
        tested_at=datetime.now(timezone.utc),
    )
    db.add(retest)

    # If successfully remediated / verified resolved, update finding remediation_status
    if payload.current_status.upper() in ("RESOLVED", "REMEDIATED", "PASSED"):
        finding.remediation_status = RemediationStatus.RESOLVED.value
        finding.updated_at = datetime.now(timezone.utc)

    await db.flush()

    await log_audit_event(
        db=db,
        action="FINDING_RETEST_RECORDED",
        user_id=user_id,
        target=finding.title,
        assessment_id=finding.assessment_id,
        actor=actor,
        details={
            "retest_id": retest.id,
            "finding_id": finding.id,
            "previous_status": payload.previous_status,
            "current_status": payload.current_status,
        }
    )
    return retest


async def list_retests_for_finding(db: AsyncSession, finding_id: str) -> List[Retest]:
    """Retrieves re-test history for a finding."""
    result = await db.execute(select(Retest).where(Retest.finding_id == finding_id).order_by(Retest.tested_at.asc()))
    return list(result.scalars().all())

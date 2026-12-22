"""
Finding Service
Manages vulnerability findings, CVSS/OWASP categorization, and remediation lifecycle.
"""
from typing import Optional, List
from datetime import datetime, timezone
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from fastapi import HTTPException, status
from backend.app.models.finding import Finding
from backend.app.models.assessment import Assessment
from backend.app.schemas.finding import FindingCreate, RemediationUpdateRequest
from backend.app.services.audit_service import log_audit_event


async def create_finding(
    db: AsyncSession,
    payload: FindingCreate,
    actor: str = "system"
) -> Finding:
    """Creates a new finding linked to an assessment."""
    assess_res = await db.execute(select(Assessment).where(Assessment.id == payload.assessment_id))
    assessment = assess_res.scalar_one_or_none()
    if not assessment:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")

    finding = Finding(
        assessment_id=payload.assessment_id,
        title=payload.title,
        description=payload.description,
        severity=payload.severity.value if hasattr(payload.severity, "value") else str(payload.severity),
        confidence=payload.confidence.value if hasattr(payload.confidence, "value") else str(payload.confidence),
        category=payload.category,
        cvss_score=payload.cvss_score,
        cvss_vector=payload.cvss_vector,
        status=payload.status.value if hasattr(payload.status, "value") else str(payload.status),
        remediation=payload.remediation,
        remediation_status=payload.remediation_status.value if hasattr(payload.remediation_status, "value") else str(payload.remediation_status),
        affected_endpoint=payload.affected_endpoint,
        remediation_code_snippet=payload.remediation_code_snippet,
        evidence=payload.evidence,
        verification=payload.verification,
    )
    db.add(finding)
    await db.flush()

    await log_audit_event(
        db=db,
        action="FINDING_DISCOVERED",
        assessment_id=assessment.id,
        target=finding.title,
        actor=actor,
        details={
            "finding_id": finding.id,
            "severity": finding.severity,
            "cvss_score": finding.cvss_score,
            "category": finding.category,
        }
    )
    return finding


async def get_finding(db: AsyncSession, finding_id: str) -> Optional[Finding]:
    """Retrieves finding by ID."""
    result = await db.execute(select(Finding).where(Finding.id == finding_id))
    return result.scalar_one_or_none()


async def list_findings(
    db: AsyncSession,
    assessment_id: Optional[str] = None,
    severity: Optional[str] = None,
    status_filter: Optional[str] = None,
    category: Optional[str] = None,
    remediation_status: Optional[str] = None,
    skip: int = 0,
    limit: int = 100
) -> List[Finding]:
    """Lists findings with optional filtering by severity, status, category, or remediation."""
    query = select(Finding).order_by(Finding.cvss_score.desc()).offset(skip).limit(limit)

    if assessment_id:
        query = query.where(Finding.assessment_id == assessment_id)
    if severity:
        query = query.where(Finding.severity == severity.upper())
    if status_filter:
        query = query.where(Finding.status == status_filter.upper())
    if category:
        query = query.where(Finding.category == category)
    if remediation_status:
        query = query.where(Finding.remediation_status == remediation_status.upper())

    result = await db.execute(query)
    return list(result.scalars().all())


async def update_remediation(
    db: AsyncSession,
    finding_id: str,
    payload: RemediationUpdateRequest,
    user_id: Optional[str] = None,
    actor: str = "system"
) -> Finding:
    """Updates remediation status with full audit tracking."""
    finding = await get_finding(db, finding_id)
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    old_status = finding.remediation_status
    new_status = payload.remediation_status.value if hasattr(payload.remediation_status, "value") else str(payload.remediation_status)
    finding.remediation_status = new_status
    finding.updated_at = datetime.now(timezone.utc)

    await log_audit_event(
        db=db,
        action="FINDING_REMEDIATION_UPDATED",
        user_id=user_id,
        target=finding.title,
        assessment_id=finding.assessment_id,
        actor=actor,
        details={
            "finding_id": finding.id,
            "old_status": old_status,
            "new_status": new_status,
            "notes": payload.notes,
        }
    )
    return finding

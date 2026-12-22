"""
Findings API Router
Filter findings, inspect cryptographic proof/evidence, manage remediation lifecycles, and execute re-tests.
Enforces role-based permissions (Developers and Analysts can remediate/re-test; Viewers are read-only).
"""
from typing import List, Optional
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
import httpx

from backend.app.core.database import get_db
from backend.app.models.finding import Finding
from backend.app.models.retest import Retest
from backend.app.models.user import User
from backend.app.models.audit_log import AuditLog
from backend.app.schemas.finding import FindingResponse, RemediationUpdateRequest, RetestResponse
from backend.app.schemas.retest import RetestRecordResponse
from backend.app.core.deps import require_permission
from backend.app.core.permissions import Permission
from shared.enums import RemediationStatus, FindingStatus, ValidationStatus, RetestResult
from assessment_engine.core.base_analyzer import CandidateFinding
from assessment_engine.validation.verifier import TwoPhaseVerifier

router = APIRouter()


@router.get("/findings", response_model=List[FindingResponse], tags=["Findings"])
async def list_findings(
    assessment_id: Optional[str] = None,
    severity: Optional[str] = None,
    confidence: Optional[str] = None,
    status_filter: Optional[str] = None,
    remediation_status: Optional[str] = None,
    owasp_category: Optional[str] = None,
    rule_id: Optional[str] = None,
    current_user: User = Depends(require_permission(Permission.FINDINGS_VIEW)),
    db: AsyncSession = Depends(get_db)
):
    """Lists findings with optional filtering by assessment, severity, confidence, status, remediation, or OWASP category."""
    query = select(Finding).order_by(Finding.cvss_score.desc())

    if assessment_id:
        query = query.where(Finding.assessment_id == assessment_id)
    if severity and severity.upper() != "ALL":
        query = query.where(Finding.severity == severity.upper())
    if confidence and confidence.upper() != "ALL":
        query = query.where(Finding.confidence == confidence.upper())
    if status_filter and status_filter.upper() != "ALL":
        query = query.where(Finding.status == status_filter.upper())
    if remediation_status and remediation_status.upper() != "ALL":
        query = query.where(Finding.remediation_status == remediation_status.upper())
    if rule_id:
        query = query.where(Finding.rule_id == rule_id)
    if owasp_category and owasp_category.upper() != "ALL":
        clean_code = owasp_category.strip().upper()
        query = query.where(Finding.category.ilike(f"%{clean_code}%"))

    result = await db.execute(query)
    return result.scalars().all()


@router.get("/taxonomy", tags=["Taxonomy"])
async def get_taxonomy(version: Optional[str] = None):
    """Returns active OWASP Top 10 categories, authentic ASVS controls, and rule mappings."""
    from shared.taxonomy import get_taxonomy_manager
    manager = get_taxonomy_manager(version=version or "2021")
    return {
        "version": manager.current_version,
        "standard": manager.raw_config.owasp_standard if manager.raw_config else "OWASP Top 10 2021",
        "asvs_version": manager.raw_config.asvs_version if manager.raw_config else "4.0.3",
        "available_versions": manager.list_available_versions(),
        "categories": [c.model_dump() for c in manager.list_categories()],
        "asvs_controls": [
            {
                "requirement_id": ctrl.requirement_id,
                "item_id": ctrl.item_id,
                "chapter_id": ctrl.chapter_id,
                "chapter_name": ctrl.chapter_name,
                "title": ctrl.title,
                "description": ctrl.description,
                "level": ctrl.level,
            }
            for ctrl in manager.get_asvs_controls()
        ],
        "rule_mappings": [
            {
                "rule_id": m.rule_id,
                "name": m.name,
                "owasp_code": m.owasp_code,
                "owasp_category": m.owasp_category.value,
                "asvs_control": m.asvs_control,
                "cwe_id": m.cwe_id,
                "default_severity": m.default_severity.value,
                "default_confidence": m.default_confidence.value,
                "description": m.description,
                "remediation": m.remediation_guidance,
            }
            for m in manager.list_rule_mappings()
        ],
    }


@router.get("/findings/{finding_id}", response_model=FindingResponse, tags=["Findings"])
async def get_finding(
    finding_id: str,
    current_user: User = Depends(require_permission(Permission.FINDINGS_VIEW)),
    db: AsyncSession = Depends(get_db)
):
    """Retrieves finding by ID."""
    result = await db.execute(select(Finding).where(Finding.id == finding_id))
    finding = result.scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    return finding


@router.patch("/findings/{finding_id}/remediation", response_model=FindingResponse, tags=["Findings"])
async def update_remediation(
    finding_id: str,
    payload: RemediationUpdateRequest,
    current_user: User = Depends(require_permission(Permission.REMEDIATION_UPDATE)),
    db: AsyncSession = Depends(get_db)
):
    """Updates remediation status. Requires DEVELOPER, SECURITY_ANALYST, or ADMIN role."""
    result = await db.execute(select(Finding).where(Finding.id == finding_id))
    finding = result.scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    old_status = finding.remediation_status
    finding.remediation_status = payload.remediation_status.value
    finding.updated_at = datetime.now(timezone.utc)

    audit = AuditLog(
        action="FINDING_REMEDIATION_UPDATED",
        user_id=current_user.id,
        assessment_id=finding.assessment_id,
        actor=current_user.email,
        details={
            "finding_id": finding.id,
            "old_status": old_status,
            "new_status": payload.remediation_status.value,
            "notes": payload.notes
        }
    )
    db.add(audit)
    await db.commit()
    await db.refresh(finding)
    return finding


@router.post("/findings/{finding_id}/retest", response_model=RetestResponse, tags=["Findings"])
async def retest_finding(
    finding_id: str,
    current_user: User = Depends(require_permission(Permission.RETEST_REQUEST)),
    db: AsyncSession = Depends(get_db)
):
    """
    Executes automated re-testing against the affected endpoint.
    Requires DEVELOPER, SECURITY_ANALYST, or ADMIN role.
    If the vulnerability has been remediated, the finding status is updated to RESOLVED.
    """
    result = await db.execute(select(Finding).where(Finding.id == finding_id))
    finding = result.scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    # Convert finding into candidate object for verifier
    candidate = CandidateFinding(
        title=finding.title,
        description=finding.description,
        owasp_category=finding.owasp_category,
        affected_endpoint=finding.affected_endpoint,
        remediation_advice=finding.remediation_advice,
        verification_probe_info=finding.verification.get("probe_info") if finding.verification else None
    )

    verifier = TwoPhaseVerifier(timeout=8.0)
    async with httpx.AsyncClient(timeout=8.0, verify=False) as client:
        reverified = await verifier.verify(candidate, client)

    # If reverified status is FALSE_POSITIVE or no longer confirmed, it means vulnerability is remediated!
    is_remediated = reverified.status != FindingStatus.CONFIRMED_FINDING

    old_status = finding.remediation_status
    retest_result = RetestResult.STILL_PRESENT.value

    if is_remediated:
        finding.remediation_status = RemediationStatus.RESOLVED.value
        retest_result = RetestResult.FIXED.value
        details = "Re-test passed: The security weakness is no longer reproducible on the target endpoint."
    elif old_status == RemediationStatus.RESOLVED.value:
        finding.remediation_status = RemediationStatus.REOPENED.value
        retest_result = RetestResult.REGRESSION.value
        details = "Re-test failed: REGRESSION! A previously resolved vulnerability has re-appeared."
    elif reverified.status == ValidationStatus.NEEDS_REVIEW.value:
        retest_result = RetestResult.INCONCLUSIVE.value
        details = "Re-test inconclusive: Manual review required to confirm."
    else:
        details = "Re-test failed: The security weakness is still present and actively reproducible."

    finding.updated_at = datetime.now(timezone.utc)
    
    # Extract evidence safely
    retest_evidence = {}
    if reverified.evidence:
        retest_evidence = reverified.evidence.model_dump(exclude_none=True)

    retest_record = Retest(
        finding_id=finding.id,
        previous_status=old_status,
        current_status=finding.remediation_status,
        notes=details,
        retest_result=retest_result,
        evidence=retest_evidence
    )
    db.add(retest_record)

    audit = AuditLog(
        action="FINDING_RETEST_EXECUTED",
        user_id=current_user.id,
        assessment_id=finding.assessment_id,
        actor=current_user.email,
        details={
            "finding_id": finding.id,
            "is_remediated": is_remediated,
            "retest_result": retest_result,
            "details": details,
            "requested_by": current_user.email
        }
    )
    db.add(audit)
    await db.commit()

    return RetestResponse(
        finding_id=finding.id,
        retest_result=retest_result,
        is_remediated=is_remediated,
        details=details,
        evidence=retest_evidence,
        timestamp=datetime.now(timezone.utc)
    )


@router.get("/retests", response_model=List[RetestRecordResponse], tags=["Retests"])
async def list_all_retests(
    finding_id: Optional[str] = None,
    current_user: User = Depends(require_permission(Permission.FINDINGS_VIEW)),
    db: AsyncSession = Depends(get_db)
):
    """Lists all automated re-test verification records."""
    query = select(Retest).order_by(Retest.tested_at.desc())
    if finding_id:
        query = query.where(Retest.finding_id == finding_id)
    result = await db.execute(query)
    return result.scalars().all()


@router.get("/findings/{finding_id}/retests", response_model=List[RetestRecordResponse], tags=["Retests"])
async def list_finding_retests(
    finding_id: str,
    current_user: User = Depends(require_permission(Permission.FINDINGS_VIEW)),
    db: AsyncSession = Depends(get_db)
):
    """Lists verification history for a specific finding."""
    query = select(Retest).where(Retest.finding_id == finding_id).order_by(Retest.tested_at.desc())
    result = await db.execute(query)
    return result.scalars().all()

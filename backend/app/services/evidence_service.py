"""
Evidence Service
Stores forensically verified security evidence.
CRITICAL SECURITY REQUIREMENT:
Encrypt or redact sensitive evidence (credentials, auth tokens, session cookies, secret keys)
prior to database persistence.
"""
from typing import Optional, List, Dict, Any
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from fastapi import HTTPException, status
from backend.app.models.evidence import Evidence
from backend.app.models.finding import Finding
from backend.app.schemas.evidence import EvidenceCreate
from backend.app.core.security import sanitize_evidence_data, encrypt_sensitive_string, decrypt_sensitive_string
from backend.app.services.audit_service import log_audit_event


async def create_evidence(
    db: AsyncSession,
    payload: EvidenceCreate,
    encrypt_payload: bool = False,
    user_id: Optional[str] = None,
    actor: str = "system"
) -> Evidence:
    """
    Creates an evidence item linked to a finding.
    Strictly redacts sensitive credentials and optionally encrypts raw references.
    """
    finding_res = await db.execute(select(Finding).where(Finding.id == payload.finding_id))
    finding = finding_res.scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    # 1. Redact all sensitive fields in data
    sanitized_data = sanitize_evidence_data(payload.sanitized_data or {})

    # 2. Encrypt references if sensitive and requested
    req_ref = payload.request_reference
    res_ref = payload.response_reference
    if encrypt_payload:
        if req_ref:
            req_ref = encrypt_sensitive_string(req_ref)
        if res_ref:
            res_ref = encrypt_sensitive_string(res_ref)

    type_val = payload.type.value if hasattr(payload.type, "value") else str(payload.type)

    evidence = Evidence(
        finding_id=finding.id,
        type=type_val,
        description=payload.description,
        sanitized_data=sanitized_data,
        screenshot_path=payload.screenshot_path,
        request_reference=req_ref,
        response_reference=res_ref,
    )
    db.add(evidence)
    await db.flush()

    await log_audit_event(
        db=db,
        action="EVIDENCE_RECORDED",
        user_id=user_id,
        target=finding.title,
        assessment_id=finding.assessment_id,
        actor=actor,
        details={
            "evidence_id": evidence.id,
            "finding_id": finding.id,
            "type": type_val,
            "is_encrypted": encrypt_payload,
        }
    )
    return evidence


async def get_evidence(db: AsyncSession, evidence_id: str) -> Optional[Evidence]:
    """Retrieves evidence record by ID."""
    result = await db.execute(select(Evidence).where(Evidence.id == evidence_id))
    return result.scalar_one_or_none()


async def list_evidence_for_finding(db: AsyncSession, finding_id: str) -> List[Evidence]:
    """Lists all evidence items associated with a finding."""
    result = await db.execute(select(Evidence).where(Evidence.finding_id == finding_id).order_by(Evidence.created_at.asc()))
    return list(result.scalars().all())

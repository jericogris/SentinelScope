"""
Audit Service
Maintains an immutable security trail for tracking administrative, scanning, and remediation actions.
"""
from typing import Optional, Dict, Any, List
from datetime import datetime, timezone
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from backend.app.models.audit_log import AuditLog


async def log_audit_event(
    db: AsyncSession,
    action: str,
    user_id: Optional[str] = None,
    target: Optional[str] = None,
    target_id: Optional[str] = None,
    assessment_id: Optional[str] = None,
    actor: str = "system",
    details: Optional[Dict[str, Any]] = None,
) -> AuditLog:
    """Creates and persists an immutable audit log record."""
    audit = AuditLog(
        action=action,
        user_id=user_id,
        target=target,
        target_id=target_id,
        assessment_id=assessment_id,
        actor=actor,
        details=details or {},
        timestamp=datetime.now(timezone.utc),
    )
    db.add(audit)
    await db.flush()
    return audit


async def list_audit_events(
    db: AsyncSession,
    user_id: Optional[str] = None,
    target_id: Optional[str] = None,
    assessment_id: Optional[str] = None,
    limit: int = 100,
) -> List[AuditLog]:
    """Retrieves audit trail with optional filtering."""
    query = select(AuditLog).order_by(AuditLog.timestamp.desc()).limit(limit)
    if user_id:
        query = query.where(AuditLog.user_id == user_id)
    if target_id:
        query = query.where(AuditLog.target_id == target_id)
    if assessment_id:
        query = query.where(AuditLog.assessment_id == assessment_id)
    result = await db.execute(query)
    return list(result.scalars().all())

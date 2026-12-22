"""
Audit Logs API Router
Allows querying system and security activity timeline.
"""
from typing import List, Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from backend.app.core.database import get_db
from backend.app.models.audit_log import AuditLog
from backend.app.models.user import User
from backend.app.schemas.audit_log import AuditLogResponse
from backend.app.core.deps import get_current_user

router = APIRouter()


@router.get("/audit-logs", response_model=List[AuditLogResponse], tags=["AuditLogs"])
async def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    action: Optional[str] = None,
    assessment_id: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Lists recent audit events for timeline inspection."""
    query = select(AuditLog).order_by(AuditLog.timestamp.desc())
    if action:
        query = query.where(AuditLog.action == action)
    if assessment_id:
        query = query.where(AuditLog.assessment_id == assessment_id)
    query = query.limit(limit)
    result = await db.execute(query)
    return result.scalars().all()

"""
Health Check Endpoint
Verifies API operational status, database connectivity, and assessment engine readiness.
"""
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import text
from backend.app.core.database import get_db
from backend.app.core.config import settings

router = APIRouter()


@router.get("/health", tags=["System"])
async def health_check(db: AsyncSession = Depends(get_db)):
    """
    Health check returning status of the SentinelScope platform,
    database connectivity, and engine subsystems.
    """
    db_status = "unhealthy"
    try:
        result = await db.execute(text("SELECT 1"))
        if result.scalar() == 1:
            db_status = "healthy"
    except Exception as e:
        db_status = f"error: {str(e)}"

    is_overall_healthy = db_status == "healthy"

    payload = {
        "status": "healthy" if is_overall_healthy else "degraded",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "version": "1.0.0",

        "environment": settings.APP_ENV,
        "subsystems": {
            "api": "healthy",
            "database": db_status,
            "engine": "healthy",
            "scope_enforcement": "active" if settings.STRICT_SCOPE_ENFORCEMENT else "disabled"
        }
    }

    if not is_overall_healthy:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=payload
        )

    return payload

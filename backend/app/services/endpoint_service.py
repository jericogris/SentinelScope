"""
Endpoint Service
Discovers, catalogs, and manages attack surface endpoints for authorized targets.
"""
from typing import Optional, List
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from fastapi import HTTPException, status
from backend.app.models.endpoint import Endpoint
from backend.app.models.target import Target
from backend.app.schemas.endpoint import EndpointCreate
from backend.app.services.audit_service import log_audit_event


async def register_endpoint(
    db: AsyncSession,
    payload: EndpointCreate,
    user_id: Optional[str] = None,
    actor: str = "system"
) -> Endpoint:
    """Registers a discovered endpoint for an authorized target."""
    target_res = await db.execute(select(Target).where(Target.id == payload.target_id))
    target = target_res.scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")

    endpoint = Endpoint(
        target_id=payload.target_id,
        url=payload.url,
        http_method=payload.http_method.upper(),
        source=payload.source.value if hasattr(payload.source, "value") else str(payload.source),
        authentication_required=payload.authentication_required,
    )
    db.add(endpoint)
    await db.flush()

    await log_audit_event(
        db=db,
        action="ENDPOINT_DISCOVERED",
        user_id=user_id,
        target=endpoint.url,
        target_id=target.id,
        actor=actor,
        details={
            "endpoint_id": endpoint.id,
            "method": endpoint.http_method,
            "source": endpoint.source,
        }
    )
    return endpoint


async def get_endpoint(db: AsyncSession, endpoint_id: str) -> Optional[Endpoint]:
    """Retrieves an endpoint by ID."""
    result = await db.execute(select(Endpoint).where(Endpoint.id == endpoint_id))
    return result.scalar_one_or_none()


async def list_endpoints(
    db: AsyncSession,
    target_id: Optional[str] = None,
    http_method: Optional[str] = None,
    source: Optional[str] = None,
    skip: int = 0,
    limit: int = 100
) -> List[Endpoint]:
    """Lists endpoints with optional filtering."""
    query = select(Endpoint).order_by(Endpoint.discovered_at.desc()).offset(skip).limit(limit)
    if target_id:
        query = query.where(Endpoint.target_id == target_id)
    if http_method:
        query = query.where(Endpoint.http_method == http_method.upper())
    if source:
        query = query.where(Endpoint.source == source.lower())
    result = await db.execute(query)
    return list(result.scalars().all())

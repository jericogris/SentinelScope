"""
Targets Management API Router
Enforces strict domain authorization, scope boundaries, role-based permissions, and audit logging.
"""
from typing import List
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from backend.app.core.database import get_db
from backend.app.models.target import Target
from backend.app.models.project import Project
from backend.app.models.endpoint import Endpoint
from backend.app.models.user import User
from backend.app.models.audit_log import AuditLog
from backend.app.schemas.target import TargetCreate, TargetUpdate, TargetResponse
from backend.app.schemas.endpoint import EndpointResponse
from backend.app.core.deps import require_permission, get_current_user
from backend.app.core.permissions import Permission
from shared.enums import EnvironmentType, TargetAuthorizationStatus
from assessment_engine.core.scope_guard import ScopeGuard

router = APIRouter()


@router.post("/targets", response_model=TargetResponse, status_code=status.HTTP_201_CREATED, tags=["Targets"])
async def create_target(
    payload: TargetCreate,
    current_user: User = Depends(require_permission(Permission.TARGETS_CONFIGURE)),
    db: AsyncSession = Depends(get_db)
):
    """
    Register a target for security assessment.
    Requires explicit authorization confirmation and authorized role (ADMIN or SECURITY_ANALYST).
    Enforces project governance, permitted environments, and explicit assessment scope.
    """
    if not payload.authorization_confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Authorization rejected: You must explicitly confirm written authorization for security testing."
        )

    target_url = payload.base_url or payload.target_url
    if not target_url:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid target URL: must be a valid HTTP or HTTPS URL."
        )

    # Validate target URL
    try:
        parsed = urlparse(target_url)
        if not parsed.hostname or parsed.scheme not in ("http", "https"):
            raise ValueError()
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid target URL: must be a valid HTTP or HTTPS URL."
        )

    # Environment check: do not allow production by default
    raw_env = payload.environment.value if hasattr(payload.environment, "value") else str(payload.environment)
    env_val = raw_env.upper()
    if env_val == EnvironmentType.PRODUCTION.value.upper() and not payload.allow_production:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Production environment is not allowed by default. Security assessments are restricted to DEVELOPMENT, STAGING, or SANDBOX."
        )

    # Ensure hostname is included in allowed_domains
    guard = ScopeGuard(allowed_domains=payload.allowed_domains, authorization_confirmed=True)
    if not guard.is_domain_in_scope(parsed.hostname):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Target hostname '{parsed.hostname}' must be explicitly matched in allowed_domains."
        )

    # Governance: Target must belong to an owner and project
    project_id = payload.project_id
    if project_id:
        proj_res = await db.execute(select(Project).where(Project.id == project_id))
        proj = proj_res.scalar_one_or_none()
        if not proj:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Associated project not found.")
    else:
        # Find user's existing project or auto-provision default governance project
        proj_res = await db.execute(select(Project).where(Project.owner_id == current_user.id))
        user_proj = proj_res.scalars().first()
        if user_proj:
            project_id = user_proj.id
        else:
            default_proj = Project(
                name="Default Governance Project",
                description="Auto-provisioned governance project for authorized security targets",
                owner_id=current_user.id
            )
            db.add(default_proj)
            await db.flush()
            project_id = default_proj.id

    target = Target(
        name=payload.name,
        base_url=target_url,
        project_id=project_id,
        owner_id=current_user.id,
        environment=env_val,
        authorization_status=TargetAuthorizationStatus.APPROVED.value,
        allowed_domains=payload.allowed_domains,
        url_prefixes=payload.url_prefixes,
        excluded_paths=payload.excluded_paths,
        assessment_scope=payload.assessment_scope or {
            "allowed_modes": ["FULL_AUDIT", "SURFACE_DISCOVERY", "HEADERS_AND_SSL", "CORS_AND_COOKIES"],
            "url_prefixes": payload.url_prefixes,
            "excluded_paths": payload.excluded_paths,
        },
        authorization_contact=payload.authorization_contact or current_user.email,
        authorization_confirmed=payload.authorization_confirmed,
    )

    db.add(target)
    await db.flush()

    audit = AuditLog(
        action="TARGET_REGISTERED",
        user_id=current_user.id,
        target_id=target.id,
        actor=current_user.email,
        details={
            "target_url": target_url,
            "project_id": project_id,
            "environment": env_val,
            "allowed_domains": payload.allowed_domains,
            "authorization_confirmed": True,
            "authorization_status": TargetAuthorizationStatus.APPROVED.value,
        }
    )
    db.add(audit)
    await db.commit()
    await db.refresh(target)
    return target


@router.get("/targets", response_model=List[TargetResponse], tags=["Targets"])
async def list_targets(
    current_user: User = Depends(require_permission(Permission.TARGETS_VIEW)),
    db: AsyncSession = Depends(get_db)
):
    """Lists all registered targets."""
    result = await db.execute(select(Target).order_by(Target.created_at.desc()))
    return result.scalars().all()


@router.get("/targets/{target_id}", response_model=TargetResponse, tags=["Targets"])
async def get_target(
    target_id: str,
    current_user: User = Depends(require_permission(Permission.TARGETS_VIEW)),
    db: AsyncSession = Depends(get_db)
):
    """Retrieves target details by ID."""
    result = await db.execute(select(Target).where(Target.id == target_id))
    target = result.scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")
    return target


@router.delete("/targets/{target_id}", status_code=status.HTTP_204_NO_CONTENT, tags=["Targets"])
async def delete_target(
    target_id: str,
    current_user: User = Depends(require_permission(Permission.TARGETS_MANAGE)),
    db: AsyncSession = Depends(get_db)
):
    """Deletes target and associated assessments. Restricted to ADMIN."""
    result = await db.execute(select(Target).where(Target.id == target_id))
    target = result.scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")

    await db.delete(target)
    audit = AuditLog(
        action="TARGET_DELETED",
        user_id=current_user.id,
        target_id=target_id,
        actor=current_user.email,
        details={"name": target.name}
    )
    db.add(audit)
    await db.commit()
    return None


@router.get("/targets/{target_id}/endpoints", response_model=List[EndpointResponse], tags=["Targets"])
async def get_target_endpoints(
    target_id: str,
    current_user: User = Depends(require_permission(Permission.TARGETS_VIEW)),
    db: AsyncSession = Depends(get_db)
):
    """Lists attack surface endpoints discovered for a target."""
    result = await db.execute(
        select(Endpoint).where(Endpoint.target_id == target_id).order_by(Endpoint.discovered_at.desc())
    )
    return result.scalars().all()


@router.get("/endpoints", response_model=List[EndpointResponse], tags=["Targets"])
async def list_all_endpoints(
    target_id: str = None,
    current_user: User = Depends(require_permission(Permission.TARGETS_VIEW)),
    db: AsyncSession = Depends(get_db)
):
    """Lists all attack surface endpoints across targets."""
    query = select(Endpoint).order_by(Endpoint.discovered_at.desc())
    if target_id:
        query = query.where(Endpoint.target_id == target_id)
    result = await db.execute(query)
    return result.scalars().all()

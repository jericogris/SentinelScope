"""
Target Service
Enforces strict domain authorization, scope boundaries, and target ownership.
Prevents assessments against arbitrary or unauthorized internet targets.
"""
from typing import Optional, List
from urllib.parse import urlparse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from fastapi import HTTPException, status
from backend.app.models.target import Target
from backend.app.models.project import Project
from backend.app.schemas.target import TargetCreate, TargetUpdate
from backend.app.core.security import validate_target_scope, check_project_ownership
from backend.app.services.audit_service import log_audit_event
from shared.enums import TargetAuthorizationStatus, EnvironmentType


def validate_target_url_and_scope(url: str, allowed_domains: List[str]) -> str:
    """
    Validates target URL syntax and ensures hostname matches authorized scope domains.
    Rejects arbitrary internet targets.
    """
    try:
        parsed = urlparse(url)
        if not parsed.hostname or parsed.scheme not in ("http", "https"):
            raise ValueError()
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid target URL: must be a valid HTTP or HTTPS URL."
        )

    if not validate_target_scope(url, allowed_domains):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Target hostname '{parsed.hostname}' must be explicitly matched in allowed_domains."
        )
    return parsed.hostname


async def create_target(
    db: AsyncSession,
    payload: TargetCreate,
    user_id: Optional[str] = None,
    user_role: str = "DEVELOPER",
    actor: str = "system"
) -> Target:
    """
    Registers a target for security assessment.
    CRITICAL SECURITY CHECKS:
    1. Explicit written authorization is required.
    2. Hostname must be explicitly matched in allowed_domains (no arbitrary internet targets).
    3. Project ownership is verified if project_id is provided.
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
            detail="Target URL (base_url or target_url) is required."
        )

    # Validate that target is strictly in allowed domains
    validate_target_url_and_scope(target_url, payload.allowed_domains)

    # If project_id is provided, enforce project ownership; if not, associate with user project
    project_id = payload.project_id
    if project_id:
        proj_res = await db.execute(select(Project).where(Project.id == project_id))
        proj = proj_res.scalar_one_or_none()
        if not proj:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Associated project not found.")
        if user_id and not check_project_ownership(proj.owner_id, user_id, user_role):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: You do not have ownership access to associate targets with this project."
            )
    else:
        # Find user project or provision default
        proj_res = await db.execute(select(Project).where(Project.owner_id == user_id)) if user_id else None
        user_proj = proj_res.scalars().first() if proj_res else None
        if user_proj:
            project_id = user_proj.id
        elif user_id:
            default_proj = Project(
                name="Default Governance Project",
                description="Auto-provisioned governance project for authorized security targets",
                owner_id=user_id
            )
            db.add(default_proj)
            await db.flush()
            project_id = default_proj.id

    env_val = payload.environment.value if hasattr(payload.environment, "value") else str(payload.environment)
    auth_status = (
        TargetAuthorizationStatus.APPROVED.value
        if payload.authorization_confirmed
        else TargetAuthorizationStatus.PENDING.value
    )

    target = Target(
        name=payload.name,
        base_url=target_url,
        project_id=project_id,
        owner_id=user_id,
        environment=env_val,
        authorization_status=auth_status,
        allowed_domains=payload.allowed_domains,
        url_prefixes=payload.url_prefixes,
        excluded_paths=payload.excluded_paths,
        assessment_scope=payload.assessment_scope or {
            "allowed_modes": ["FULL_AUDIT", "SURFACE_DISCOVERY", "HEADERS_AND_SSL", "CORS_AND_COOKIES"],
            "url_prefixes": payload.url_prefixes,
            "excluded_paths": payload.excluded_paths,
        },
        authorization_contact=payload.authorization_contact,
        authorization_confirmed=payload.authorization_confirmed,
    )
    db.add(target)
    await db.flush()

    await log_audit_event(
        db=db,
        action="TARGET_REGISTERED",
        user_id=user_id,
        target=target.name,
        target_id=target.id,
        actor=actor or payload.authorization_contact or "system",
        details={
            "target_url": target_url,
            "allowed_domains": payload.allowed_domains,
            "environment": env_val,
            "authorization_confirmed": True
        }
    )
    return target


async def get_target(
    db: AsyncSession,
    target_id: str,
    user_id: Optional[str] = None,
    user_role: str = "DEVELOPER"
) -> Target:
    """Retrieves target by ID, checking project ownership if linked to a project."""
    result = await db.execute(select(Target).where(Target.id == target_id))
    target = result.scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found.")

    if target.project_id and user_id and user_role.upper() != "ADMIN":
        proj_res = await db.execute(select(Project).where(Project.id == target.project_id))
        proj = proj_res.scalar_one_or_none()
        if proj and not check_project_ownership(proj.owner_id, user_id, user_role):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden: Target access denied.")

    return target


async def list_targets(
    db: AsyncSession,
    project_id: Optional[str] = None,
    skip: int = 0,
    limit: int = 100
) -> List[Target]:
    """Lists targets, optionally filtered by project_id."""
    query = select(Target).order_by(Target.created_at.desc()).offset(skip).limit(limit)
    if project_id:
        query = query.where(Target.project_id == project_id)
    result = await db.execute(query)
    return list(result.scalars().all())


async def update_target(
    db: AsyncSession,
    target_id: str,
    payload: TargetUpdate,
    user_id: Optional[str] = None,
    user_role: str = "DEVELOPER",
    actor: str = "system"
) -> Target:
    """Updates target with scope re-validation if base_url or allowed_domains change."""
    target = await get_target(db, target_id, user_id, user_role)

    new_url = payload.base_url or payload.target_url or target.base_url
    new_domains = payload.allowed_domains or target.allowed_domains

    if payload.base_url or payload.target_url or payload.allowed_domains:
        validate_target_url_and_scope(new_url, new_domains)
        target.base_url = new_url
        target.allowed_domains = new_domains

    if payload.name is not None:
        target.name = payload.name
    if payload.environment is not None:
        target.environment = payload.environment.value if hasattr(payload.environment, "value") else str(payload.environment)
    if payload.authorization_status is not None:
        target.authorization_status = payload.authorization_status.value if hasattr(payload.authorization_status, "value") else str(payload.authorization_status)
    if payload.url_prefixes is not None:
        target.url_prefixes = payload.url_prefixes
    if payload.excluded_paths is not None:
        target.excluded_paths = payload.excluded_paths
    if payload.authorization_contact is not None:
        target.authorization_contact = payload.authorization_contact
    if payload.authorization_confirmed is not None:
        target.authorization_confirmed = payload.authorization_confirmed

    await log_audit_event(
        db=db,
        action="TARGET_UPDATED",
        user_id=user_id,
        target=target.name,
        target_id=target.id,
        actor=actor,
        details={"name": target.name, "base_url": target.base_url}
    )
    return target


async def delete_target(
    db: AsyncSession,
    target_id: str,
    user_id: Optional[str] = None,
    user_role: str = "DEVELOPER",
    actor: str = "system"
) -> None:
    """Deletes target after checking project ownership."""
    target = await get_target(db, target_id, user_id, user_role)
    target_name = target.name
    await db.delete(target)

    await log_audit_event(
        db=db,
        action="TARGET_DELETED",
        user_id=user_id,
        target=target_name,
        target_id=target_id,
        actor=actor,
        details={"name": target_name}
    )

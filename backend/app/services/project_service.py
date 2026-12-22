"""
Project Service
Enforces project ownership, boundary isolation, and role-based access.
"""
from typing import Optional, List
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from fastapi import HTTPException, status
from backend.app.models.project import Project
from backend.app.models.user import User
from backend.app.schemas.project import ProjectCreate, ProjectUpdate
from backend.app.core.security import check_project_ownership
from backend.app.services.audit_service import log_audit_event


async def create_project(
    db: AsyncSession,
    payload: ProjectCreate,
    owner_id: str,
    actor: str = "system"
) -> Project:
    """Creates a new project owned by the specified user."""
    # Verify owner exists
    owner_res = await db.execute(select(User).where(User.id == owner_id))
    owner = owner_res.scalar_one_or_none()
    if not owner:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Owner user not found.")

    project = Project(
        name=payload.name,
        description=payload.description,
        owner_id=owner_id,
    )
    db.add(project)
    await db.flush()

    await log_audit_event(
        db=db,
        action="PROJECT_CREATED",
        user_id=owner_id,
        target=project.name,
        actor=actor,
        details={"project_id": project.id, "name": project.name, "owner_id": owner_id}
    )
    return project


async def get_project(
    db: AsyncSession,
    project_id: str,
    user_id: Optional[str] = None,
    user_role: str = "DEVELOPER"
) -> Project:
    """
    Retrieves a project by ID, strictly enforcing project ownership.
    """
    result = await db.execute(select(Project).where(Project.id == project_id))
    project = result.scalar_one_or_none()
    if not project:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found.")

    if user_id and not check_project_ownership(project.owner_id, user_id, user_role):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: You do not have ownership access to this project."
        )
    return project


async def list_projects(
    db: AsyncSession,
    user_id: Optional[str] = None,
    user_role: str = "DEVELOPER",
    skip: int = 0,
    limit: int = 100
) -> List[Project]:
    """
    Lists projects. Admins see all projects; developers and viewers see only their owned projects.
    """
    query = select(Project).order_by(Project.created_at.desc()).offset(skip).limit(limit)
    if user_role.upper() != "ADMIN" and user_id:
        query = query.where(Project.owner_id == user_id)

    result = await db.execute(query)
    return list(result.scalars().all())


async def update_project(
    db: AsyncSession,
    project_id: str,
    payload: ProjectUpdate,
    user_id: Optional[str] = None,
    user_role: str = "DEVELOPER",
    actor: str = "system"
) -> Project:
    """Updates project details after verifying project ownership."""
    project = await get_project(db, project_id, user_id, user_role)

    if payload.name is not None:
        project.name = payload.name
    if payload.description is not None:
        project.description = payload.description

    await log_audit_event(
        db=db,
        action="PROJECT_UPDATED",
        user_id=user_id,
        target=project.name,
        actor=actor,
        details={"project_id": project.id, "name": project.name}
    )
    return project


async def delete_project(
    db: AsyncSession,
    project_id: str,
    user_id: Optional[str] = None,
    user_role: str = "DEVELOPER",
    actor: str = "system"
) -> None:
    """Deletes project and cascades deletions after verifying project ownership."""
    project = await get_project(db, project_id, user_id, user_role)
    project_name = project.name

    await db.delete(project)
    await log_audit_event(
        db=db,
        action="PROJECT_DELETED",
        user_id=user_id,
        target=project_name,
        actor=actor,
        details={"project_id": project_id, "name": project_name}
    )

"""
Projects API Router
Project workspace management and boundary isolation.
Enforces role-based permissions (ADMIN and SECURITY_ANALYST can create/manage projects).
"""
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from backend.app.core.database import get_db
from backend.app.schemas.project import ProjectCreate, ProjectResponse, ProjectUpdate
from backend.app.schemas.target import TargetResponse
from backend.app.schemas.assessment import AssessmentResponse
from backend.app.models.user import User
from backend.app.core.deps import require_permission, get_current_user
from backend.app.core.permissions import Permission
from backend.app.services.project_service import (
    create_project,
    get_project,
    list_projects,
    update_project,
    delete_project,
)
from backend.app.services.target_service import list_targets
from backend.app.services.assessment_service import list_assessments

router = APIRouter()


@router.post("/projects", response_model=ProjectResponse, status_code=status.HTTP_201_CREATED, tags=["Projects"])
async def create_new_project(
    payload: ProjectCreate,
    owner_id: Optional[str] = None,
    current_user: User = Depends(require_permission(Permission.PROJECTS_CREATE)),
    db: AsyncSession = Depends(get_db)
):
    """Creates a new project. Requires ADMIN or SECURITY_ANALYST role."""
    effective_owner = owner_id or payload.owner_id or current_user.id
    return await create_project(db, payload, owner_id=effective_owner, actor=current_user.email)


@router.get("/projects", response_model=List[ProjectResponse], tags=["Projects"])
async def get_all_projects(
    owner_id: Optional[str] = None,
    skip: int = 0,
    limit: int = 100,
    current_user: User = Depends(require_permission(Permission.PROJECTS_VIEW)),
    db: AsyncSession = Depends(get_db)
):
    """Lists projects, optionally filtered by owner."""
    user_id = owner_id or (current_user.id if current_user.role != "ADMIN" else None)
    return await list_projects(db, user_id=user_id, user_role=current_user.role, skip=skip, limit=limit)


@router.get("/projects/{project_id}", response_model=ProjectResponse, tags=["Projects"])
async def get_single_project(
    project_id: str,
    current_user: User = Depends(require_permission(Permission.PROJECTS_VIEW)),
    db: AsyncSession = Depends(get_db)
):
    """Retrieves project details."""
    return await get_project(db, project_id, user_id=current_user.id, user_role=current_user.role)


@router.patch("/projects/{project_id}", response_model=ProjectResponse, tags=["Projects"])
async def update_single_project(
    project_id: str,
    payload: ProjectUpdate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Updates project information. Requires ADMIN or project owner."""
    return await update_project(
        db,
        project_id,
        payload,
        user_id=current_user.id,
        user_role=current_user.role,
        actor=current_user.email,
    )


@router.delete("/projects/{project_id}", status_code=status.HTTP_204_NO_CONTENT, tags=["Projects"])
async def delete_single_project(
    project_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Deletes project and cascades deletions. Requires ADMIN or project owner."""
    await delete_project(
        db,
        project_id,
        user_id=current_user.id,
        user_role=current_user.role,
        actor=current_user.email,
    )
    return None


@router.get("/projects/{project_id}/targets", response_model=List[TargetResponse], tags=["Projects"])
async def get_project_targets(
    project_id: str,
    current_user: User = Depends(require_permission(Permission.PROJECTS_VIEW)),
    db: AsyncSession = Depends(get_db)
):
    """Lists all targets associated with a project."""
    await get_project(db, project_id, user_id=current_user.id, user_role=current_user.role)
    return await list_targets(db, project_id=project_id)


@router.get("/projects/{project_id}/assessments", response_model=List[AssessmentResponse], tags=["Projects"])
async def get_project_assessments(
    project_id: str,
    current_user: User = Depends(require_permission(Permission.PROJECTS_VIEW)),
    db: AsyncSession = Depends(get_db)
):
    """Lists all assessments associated with a project."""
    await get_project(db, project_id, user_id=current_user.id, user_role=current_user.role)
    return await list_assessments(db, project_id=project_id)

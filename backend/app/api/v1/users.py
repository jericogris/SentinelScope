"""
Users API Router
User management and administrative controls.
Restricted to ADMIN users for creation and listing.
"""
from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from backend.app.core.database import get_db
from backend.app.schemas.user import UserCreate, UserResponse, UserUpdate
from backend.app.models.user import User
from backend.app.core.deps import require_permission, get_current_user
from backend.app.core.permissions import Permission
from backend.app.services.user_service import create_user, get_user, list_users, update_user, delete_user

router = APIRouter()


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED, tags=["Users"])
async def register_user(
    payload: UserCreate,
    current_user: User = Depends(require_permission(Permission.USERS_MANAGE)),
    db: AsyncSession = Depends(get_db)
):
    """Creates a new user. Restricted to ADMIN."""
    return await create_user(db, payload, actor=current_user.email)


@router.get("/users", response_model=List[UserResponse], tags=["Users"])
async def get_all_users(
    skip: int = 0,
    limit: int = 100,
    current_user: User = Depends(require_permission(Permission.USERS_MANAGE)),
    db: AsyncSession = Depends(get_db)
):
    """Lists users. Restricted to ADMIN."""
    return await list_users(db, skip=skip, limit=limit)


@router.get("/users/{user_id}", response_model=UserResponse, tags=["Users"])
async def get_user_by_id(
    user_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Retrieves user by ID. Permitted for ADMIN or the user themselves."""
    if current_user.role != "ADMIN" and current_user.id != user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: You cannot inspect other user profiles."
        )
    user = await get_user(db, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    return user


@router.patch("/users/{user_id}", response_model=UserResponse, tags=["Users"])
async def update_user_details(
    user_id: str,
    payload: UserUpdate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """Updates user information. Permitted for ADMIN or the user themselves."""
    if current_user.role != "ADMIN" and current_user.id != user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: You cannot modify other user accounts."
        )
    # Non-admins cannot elevate their own role
    if payload.role and current_user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Forbidden: Only administrators can modify user roles."
        )
    return await update_user(db, user_id, payload, actor=current_user.email)


@router.delete("/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT, tags=["Users"])
async def delete_user_by_id(
    user_id: str,
    current_user: User = Depends(require_permission(Permission.USERS_MANAGE)),
    db: AsyncSession = Depends(get_db)
):
    """Deletes a user account. Restricted to ADMIN."""
    if current_user.id == user_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete your own administrative account."
        )
    await delete_user(db, user_id, actor=current_user.email, actor_id=current_user.id)
    await db.commit()
    return None

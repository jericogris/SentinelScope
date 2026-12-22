"""
User Service
Enforces authentication security, password hashing with bcrypt (never raw passwords),
and user role governance.
"""
from typing import Optional, List
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from fastapi import HTTPException, status
from backend.app.models.user import User
from backend.app.schemas.user import UserCreate, UserUpdate
from backend.app.core.security import hash_password, verify_password
from backend.app.services.audit_service import log_audit_event


async def create_user(db: AsyncSession, payload: UserCreate, actor: str = "system") -> User:
    """
    Creates a new user account.
    CRITICAL: Never stores raw passwords. Passwords are salted and hashed via bcrypt.
    """
    # Check for existing email
    existing = await get_user_by_email(db, payload.email)
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"User with email '{payload.email}' already exists."
        )

    # Hash the password with bcrypt (never store raw passwords!)
    hashed_pw = hash_password(payload.password)

    user = User(
        name=payload.name,
        email=payload.email.lower().strip(),
        role=payload.role.value if hasattr(payload.role, "value") else str(payload.role),
        password_hash=hashed_pw,
    )
    db.add(user)
    await db.flush()

    await log_audit_event(
        db=db,
        action="USER_CREATED",
        user_id=user.id,
        target=user.email,
        actor=actor,
        details={"name": user.name, "email": user.email, "role": user.role}
    )
    return user


async def get_user(db: AsyncSession, user_id: str) -> Optional[User]:
    """Retrieves a user by ID."""
    result = await db.execute(select(User).where(User.id == user_id))
    return result.scalar_one_or_none()


async def get_user_by_email(db: AsyncSession, email: str) -> Optional[User]:
    """Retrieves a user by email address."""
    result = await db.execute(select(User).where(User.email == email.lower().strip()))
    return result.scalar_one_or_none()


async def authenticate_user(db: AsyncSession, email: str, plain_password: str) -> Optional[User]:
    """
    Authenticates a user by email and plaintext password.
    Compares using constant-time bcrypt verification.
    """
    user = await get_user_by_email(db, email)
    if not user:
        return None
    if not verify_password(plain_password, user.password_hash):
        return None
    return user


async def list_users(db: AsyncSession, skip: int = 0, limit: int = 100) -> List[User]:
    """Lists all users."""
    result = await db.execute(select(User).offset(skip).limit(limit).order_by(User.created_at.desc()))
    return list(result.scalars().all())


async def update_user(
    db: AsyncSession,
    user_id: str,
    payload: UserUpdate,
    actor: str = "system"
) -> User:
    """Updates user information, re-hashing password if changed."""
    user = await get_user(db, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    if payload.name is not None:
        user.name = payload.name
    if payload.email is not None:
        # Check email uniqueness
        existing = await get_user_by_email(db, payload.email)
        if existing and existing.id != user.id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Email '{payload.email}' is already in use."
            )
        user.email = payload.email.lower().strip()
    if payload.role is not None:
        user.role = payload.role.value if hasattr(payload.role, "value") else str(payload.role)
    if payload.password is not None:
        user.password_hash = hash_password(payload.password)

    await log_audit_event(
        db=db,
        action="USER_UPDATED",
        user_id=user.id,
        target=user.email,
        actor=actor,
        details={"name": user.name, "email": user.email, "role": user.role}
    )
    return user


async def delete_user(
    db: AsyncSession,
    user_id: str,
    actor: str = "system",
    actor_id: Optional[str] = None
) -> bool:
    """Deletes a user account and records audit event."""
    user = await get_user(db, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    email = user.email
    name = user.name
    role = user.role

    # Clean up foreign key references in targets and assessments
    from backend.app.models.target import Target
    from backend.app.models.assessment import Assessment
    from sqlalchemy import update
    await db.execute(update(Target).where(Target.owner_id == user_id).values(owner_id=None))
    await db.execute(update(Assessment).where(Assessment.started_by == user_id).values(started_by=None))

    await db.delete(user)
    await log_audit_event(
        db=db,
        action="USER_DELETED",
        user_id=actor_id,
        target=email,
        actor=actor,
        details={"deleted_user_id": user_id, "name": name, "email": email, "role": role}
    )
    return True

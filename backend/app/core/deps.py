"""
FastAPI Dependencies for Authentication & Role-Based Authorization
Enforces JWT validation, token revocation checks, and fine-grained RBAC permission boundaries.
"""
from typing import Optional, Callable
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from backend.app.core.database import get_db
from backend.app.core.security import decode_access_token
from backend.app.core.permissions import has_permission, has_role
from backend.app.models.user import User

oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl="/api/v1/auth/login",
    auto_error=False,
)


async def get_current_user(
    token: Optional[str] = Depends(oauth2_scheme),
    db: AsyncSession = Depends(get_db)
) -> User:
    """
    Extracts and cryptographically validates the Bearer token.
    Retrieves the corresponding User from the database.
    Rejects missing, expired, invalid, or revoked tokens with HTTP 401 Unauthorized.
    """
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Bearer token not provided.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Validates signature, expiration, and revocation status
    payload = decode_access_token(token)

    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User associated with token no longer exists.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Attach token JTI to user instance for downstream access (e.g. logout)
    setattr(user, "_current_jti", payload.get("jti"))
    return user


async def get_optional_current_user(
    token: Optional[str] = Depends(oauth2_scheme),
    db: AsyncSession = Depends(get_db)
) -> Optional[User]:
    """Retrieves user if valid token is provided; otherwise returns None."""
    if not token:
        return None
    try:
        return await get_current_user(token=token, db=db)
    except HTTPException:
        return None


def require_role(*allowed_roles: str) -> Callable:
    """Dependency factory that restricts endpoint access to specified roles."""
    async def role_checker(current_user: User = Depends(get_current_user)) -> User:
        if not has_role(current_user.role, *allowed_roles):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: Role '{current_user.role}' is not authorized to access this resource."
            )
        return current_user
    return role_checker


def require_permission(permission: str) -> Callable:
    """Dependency factory that enforces fine-grained RBAC permissions."""
    async def permission_checker(current_user: User = Depends(get_current_user)) -> User:
        if not has_permission(current_user.role, permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: You lack the required permission '{permission}' for this operation."
            )
        return current_user
    return permission_checker

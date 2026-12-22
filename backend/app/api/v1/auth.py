"""
Authentication API Router
Handles User Registration, Login (with rate limiting), Logout (with token revocation),
and Profile Inspection.
"""
from typing import Dict, Any, List
from datetime import timedelta
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from backend.app.core.database import get_db
from backend.app.schemas.auth import RegisterRequest, LoginRequest, TokenResponse
from backend.app.schemas.user import UserResponse
from backend.app.models.user import User
from backend.app.core.security import create_access_token, revoke_token, DEFAULT_ACCESS_TOKEN_EXPIRE_MINUTES
from backend.app.core.rate_limiter import check_login_rate_limit, login_rate_limiter
from backend.app.core.permissions import ROLE_PERMISSIONS, normalize_role
from backend.app.core.deps import get_current_user
from backend.app.services.user_service import create_user, authenticate_user
from backend.app.services.audit_service import log_audit_event
from backend.app.schemas.user import UserCreate

router = APIRouter(prefix="/auth", tags=["Authentication"])


def get_client_ip(request: Request) -> str:
    """Extracts client IP address safely from request."""
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register(
    payload: RegisterRequest,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    """
    Register a new user account.
    Passwords are required to meet complexity standards and are salted/hashed with bcrypt.
    """
    client_ip = get_client_ip(request)

    # Convert to UserCreate
    user_create = UserCreate(
        name=payload.name,
        email=payload.email,
        password=payload.password,
        role=payload.role,
    )

    user = await create_user(db, user_create, actor=client_ip)
    await log_audit_event(
        db=db,
        action="AUTH_REGISTER_SUCCESS",
        user_id=user.id,
        target=user.email,
        actor=client_ip,
        details={"name": user.name, "email": user.email, "role": user.role}
    )
    await db.commit()
    return user


@router.post("/login", response_model=TokenResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    """
    Authenticate with email and password to receive a JWT access token.
    Enforces rate limiting to prevent brute force attacks.
    Returns generic error responses to prevent user enumeration.
    """
    client_ip = get_client_ip(request)
    rate_limit_key = f"{client_ip}:{payload.email.lower()}"

    # 1. Enforce Rate Limiting (max 5 attempts per 60 seconds)
    check_login_rate_limit(rate_limit_key, max_attempts=5, window_seconds=60)

    # 2. Authenticate User
    user = await authenticate_user(db, payload.email, payload.password)
    if not user:
        login_rate_limiter.record_attempt(rate_limit_key, window_seconds=60)
        await log_audit_event(
            db=db,
            action="AUTH_LOGIN_FAILED",
            target=payload.email,
            actor=client_ip,
            details={"email": payload.email, "reason": "invalid_credentials"}
        )
        await db.commit()
        # Secure, generic error response
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # 3. Clear rate limit counter on success
    login_rate_limiter.reset(rate_limit_key)

    # 4. Generate JWT Access Token
    if user.role == "VIEWER":
        expires_delta = timedelta(minutes=30)
        expires_in = 30 * 60
    else:
        expires_delta = None
        expires_in = DEFAULT_ACCESS_TOKEN_EXPIRE_MINUTES * 60

    access_token = create_access_token(
        subject=user.id,
        role=user.role,
        email=user.email,
        expires_delta=expires_delta,
    )

    await log_audit_event(
        db=db,
        action="AUTH_LOGIN_SUCCESS",
        user_id=user.id,
        target=user.email,
        actor=client_ip,
        details={"email": user.email, "role": user.role}
    )
    await db.commit()

    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=expires_in,
        user=UserResponse.model_validate(user),
    )


@router.post("/guest-viewer", response_model=TokenResponse)
async def guest_viewer_login(
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    """
    Immediate 30-minute guest viewer session without credentials.
    Enables instant evaluation and project viewing for 30 minutes without requiring email/password.
    """
    from backend.app.core.security import hash_password
    from shared.enums import UserRole

    client_ip = get_client_ip(request)
    result = await db.execute(select(User).where(User.email == "viewer@sentinel.internal"))
    user = result.scalars().first()
    if not user:
        user = User(
            email="viewer@sentinel.internal",
            name="Guest Viewer",
            role=UserRole.VIEWER.value,
            password_hash=hash_password("ViewerAccess*2026")
        )
        db.add(user)
        await db.commit()
        await db.refresh(user)

    # 30-minute strict expiration for viewers
    expires_delta = timedelta(minutes=30)
    expires_in = 30 * 60

    access_token = create_access_token(
        subject=user.id,
        role=user.role,
        email=user.email,
        expires_delta=expires_delta,
    )

    await log_audit_event(
        db=db,
        action="AUTH_GUEST_VIEWER_LOGIN",
        user_id=user.id,
        target=user.email,
        actor=client_ip,
        details={"email": user.email, "role": user.role, "duration_minutes": 30}
    )
    await db.commit()

    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=expires_in,
        user=UserResponse.model_validate(user),
    )


@router.post("/logout")
async def logout(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    Logout the authenticated user.
    Revokes the current JWT access token so it cannot be used again.
    """
    client_ip = get_client_ip(request)
    jti = getattr(current_user, "_current_jti", None)
    if jti:
        revoke_token(jti)

    await log_audit_event(
        db=db,
        action="AUTH_LOGOUT",
        user_id=current_user.id,
        target=current_user.email,
        actor=client_ip,
        details={"jti_revoked": jti}
    )
    await db.commit()
    return {"detail": "Successfully logged out."}


@router.get("/me")
async def get_current_user_profile(
    current_user: User = Depends(get_current_user)
) -> Dict[str, Any]:
    """Retrieves current user identity, role, and granted permissions."""
    role_norm = normalize_role(current_user.role)
    permissions = sorted(list(ROLE_PERMISSIONS.get(role_norm, set())))
    return {
        "id": current_user.id,
        "name": current_user.name,
        "email": current_user.email,
        "role": current_user.role,
        "created_at": current_user.created_at,
        "permissions": permissions,
    }

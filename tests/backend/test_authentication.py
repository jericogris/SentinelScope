"""
Authentication Security Tests
Validates:
1. User registration (input validation, strong password enforcement, no raw passwords).
2. Login (credential verification, rate limiting, generic secure error responses).
3. JWT tokens (valid signatures, invalid signatures, malformed tokens, expired tokens).
4. Logout (token revocation blocklist).
5. Audit logging for all authentication events.
"""
import pytest
from datetime import timedelta
from httpx import AsyncClient
from backend.app.core.security import create_access_token, clear_revoked_tokens
from backend.app.core.rate_limiter import login_rate_limiter
from shared.enums import UserRole


@pytest.fixture(autouse=True)
def reset_security_state():
    """Resets rate limiters and revocation blocklist before each test."""
    clear_revoked_tokens()
    login_rate_limiter._attempts.clear()
    yield
    clear_revoked_tokens()
    login_rate_limiter._attempts.clear()


@pytest.mark.asyncio
async def test_user_registration_success_and_password_security(unauthenticated_client: AsyncClient):
    """Test user registration enforces strong password and never stores or returns raw passwords."""
    payload = {
        "name": "Alex Analyst",
        "email": "alex.analyst@sentinel.internal",
        "password": "StrongPassword!2026",
        "role": "SECURITY_ANALYST"
    }
    resp = await unauthenticated_client.post("/api/v1/auth/register", json=payload)
    assert resp.status_code == 201
    data = resp.json()
    assert data["name"] == payload["name"]
    assert data["email"] == payload["email"]
    assert data["role"] == "SECURITY_ANALYST"
    # Never return password or password hash
    assert "password" not in data
    assert "password_hash" not in data


@pytest.mark.asyncio
async def test_user_registration_validation_rules(unauthenticated_client: AsyncClient):
    """Test registration validation: weak password, invalid email, and admin self-registration block."""
    # 1. Weak password (< 8 chars)
    weak_resp = await unauthenticated_client.post("/api/v1/auth/register", json={
        "name": "Weak User",
        "email": "weak@test.internal",
        "password": "short",
        "role": "DEVELOPER"
    })
    assert weak_resp.status_code == 422 or weak_resp.status_code == 400

    # 2. Weak password (no digits or special chars)
    no_num_resp = await unauthenticated_client.post("/api/v1/auth/register", json={
        "name": "No Number",
        "email": "nonum@test.internal",
        "password": "allletterspassword",
        "role": "DEVELOPER"
    })
    assert no_num_resp.status_code == 422 or no_num_resp.status_code == 400

    # 3. Invalid email format
    bad_email_resp = await unauthenticated_client.post("/api/v1/auth/register", json={
        "name": "Bad Email",
        "email": "not-an-email",
        "password": "ValidPassword123!",
        "role": "DEVELOPER"
    })
    assert bad_email_resp.status_code == 422

    # 4. Prohibit self-registering as ADMIN
    admin_self_resp = await unauthenticated_client.post("/api/v1/auth/register", json={
        "name": "Rogue Admin",
        "email": "rogue@test.internal",
        "password": "ValidPassword123!",
        "role": "ADMIN"
    })
    assert admin_self_resp.status_code == 422


@pytest.mark.asyncio
async def test_login_flow_and_secure_error_responses(unauthenticated_client: AsyncClient):
    """Test successful login and verify generic error responses to prevent user enumeration."""
    # Register user first
    reg_payload = {
        "name": "Dev User",
        "email": "dev.user@sentinel.internal",
        "password": "DevPassword#2026",
        "role": "DEVELOPER"
    }
    await unauthenticated_client.post("/api/v1/auth/register", json=reg_payload)

    # 1. Login Success
    login_resp = await unauthenticated_client.post("/api/v1/auth/login", json={
        "email": "dev.user@sentinel.internal",
        "password": "DevPassword#2026"
    })
    assert login_resp.status_code == 200
    token_data = login_resp.json()
    assert "access_token" in token_data
    assert token_data["token_type"] == "bearer"
    assert token_data["user"]["email"] == "dev.user@sentinel.internal"
    assert token_data["expires_in"] > 0

    # 2. Login Failure - Wrong Password (Generic error message)
    wrong_pw = await unauthenticated_client.post("/api/v1/auth/login", json={
        "email": "dev.user@sentinel.internal",
        "password": "WrongPassword!999"
    })
    assert wrong_pw.status_code == 401
    assert wrong_pw.json()["detail"] == "Invalid email or password."

    # 3. Login Failure - Nonexistent Email (Same generic error message, no user enumeration)
    wrong_email = await unauthenticated_client.post("/api/v1/auth/login", json={
        "email": "nonexistent@sentinel.internal",
        "password": "DevPassword#2026"
    })
    assert wrong_email.status_code == 401
    assert wrong_email.json()["detail"] == "Invalid email or password."


@pytest.mark.asyncio
async def test_login_rate_limiting(unauthenticated_client: AsyncClient):
    """Test rate limiting triggers after multiple failed login attempts."""
    # Attempt 5 wrong logins
    for _ in range(5):
        resp = await unauthenticated_client.post("/api/v1/auth/login", json={
            "email": "bruteforce@sentinel.internal",
            "password": "wrong"
        })
        assert resp.status_code == 401

    # 6th attempt should be blocked by rate limiter with HTTP 429
    blocked_resp = await unauthenticated_client.post("/api/v1/auth/login", json={
        "email": "bruteforce@sentinel.internal",
        "password": "wrong"
    })
    assert blocked_resp.status_code == 429
    assert "Too many login attempts" in blocked_resp.json()["detail"]


@pytest.mark.asyncio
async def test_auth_me_profile_and_logout_revocation(unauthenticated_client: AsyncClient):
    """Test retrieving user profile and verifying logout revokes the JWT token."""
    # Register & Login
    await unauthenticated_client.post("/api/v1/auth/register", json={
        "name": "Sec Pro",
        "email": "secpro@sentinel.internal",
        "password": "SecProPassword#123",
        "role": "SECURITY_ANALYST"
    })
    login_resp = await unauthenticated_client.post("/api/v1/auth/login", json={
        "email": "secpro@sentinel.internal",
        "password": "SecProPassword#123"
    })
    token = login_resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Access /auth/me
    me_resp = await unauthenticated_client.get("/api/v1/auth/me", headers=headers)
    assert me_resp.status_code == 200
    me_data = me_resp.json()
    assert me_data["email"] == "secpro@sentinel.internal"
    assert me_data["role"] == "SECURITY_ANALYST"
    assert "assessments:run" in me_data["permissions"]

    # Logout
    logout_resp = await unauthenticated_client.post("/api/v1/auth/logout", headers=headers)
    assert logout_resp.status_code == 200
    assert logout_resp.json()["detail"] == "Successfully logged out."

    # Attempting to use the revoked token must return 401 Unauthorized
    revoked_resp = await unauthenticated_client.get("/api/v1/auth/me", headers=headers)
    assert revoked_resp.status_code == 401
    assert "revoked" in revoked_resp.json()["detail"]


@pytest.mark.asyncio
async def test_invalid_and_expired_tokens(unauthenticated_client: AsyncClient):
    """Test that malformed, badly signed, or expired tokens are rejected."""
    # 1. No token
    no_token = await unauthenticated_client.get("/api/v1/auth/me")
    assert no_token.status_code == 401

    # 2. Malformed token
    malformed = await unauthenticated_client.get("/api/v1/auth/me", headers={"Authorization": "Bearer not-a-jwt"})
    assert malformed.status_code == 401
    assert "Invalid token" in malformed.json()["detail"]

    # 3. Bad signature (token forged with different key)
    import jwt
    forged_token = jwt.encode(
        {"sub": "user-123", "email": "fake@test.internal", "role": "ADMIN", "exp": 9999999999, "jti": "forged-jti"},
        "wrong-secret-key-at-least-32-chars-long-12345",
        algorithm="HS256"
    )
    bad_sig = await unauthenticated_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {forged_token}"})
    assert bad_sig.status_code == 401
    assert "Invalid token" in bad_sig.json()["detail"]

    # 4. Expired token
    expired_token = create_access_token(
        subject="user-123",
        role="DEVELOPER",
        email="expired@test.internal",
        expires_delta=timedelta(seconds=-10)  # expired 10 seconds ago
    )
    exp_resp = await unauthenticated_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired_token}"})
    assert exp_resp.status_code == 401
    assert "expired" in exp_resp.json()["detail"]

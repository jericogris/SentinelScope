"""
Security & Cryptography Utilities for SentinelScope
Enforces:
1. Strict password hashing using modern bcrypt (never store raw passwords)
2. JWT generation, cryptographic verification, and token revocation
3. Evidence redaction & encryption for sensitive data at rest
4. Ownership and role-based access validation
5. Strict domain scope validation
"""
import re
import base64
import hashlib
import uuid
from typing import Any, Dict, List, Optional
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse
import bcrypt
import jwt
from cryptography.fernet import Fernet
from fastapi import HTTPException, status
from backend.app.core.config import settings

# JWT configuration
JWT_ALGORITHM = "HS256"
DEFAULT_ACCESS_TOKEN_EXPIRE_MINUTES = 60

# In-memory token revocation blocklist (tracks revoked JTIs)
_REVOKED_TOKENS = set()

# Sensitive keys to redact in evidence dictionaries
SENSITIVE_KEY_PATTERNS = [
    r"auth",
    r"bearer",
    r"cookie",
    r"token",
    r"password",
    r"secret",
    r"key",
    r"session",
    r"jwt",
    r"credential",
    r"private",
]

SENSITIVE_REGEX = re.compile("|".join(SENSITIVE_KEY_PATTERNS), re.IGNORECASE)


def hash_password(password: str) -> str:
    """Hashes a plaintext password using bcrypt with random salt. Never store raw passwords."""
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verifies a plain password against the stored bcrypt hash using constant-time comparison."""
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False


def validate_password_strength(password: str) -> None:
    """
    Validates password complexity.
    Requires at least 8 characters, at most 128 characters,
    and a mix of letters and digits/special characters.
    """
    if len(password) < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must be at least 8 characters long."
        )
    if len(password) > 128:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must not exceed 128 characters."
        )
    has_letter = any(c.isalpha() for c in password)
    has_digit_or_special = any(c.isdigit() or not c.isalnum() for c in password)
    if not (has_letter and has_digit_or_special):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must contain both letters and at least one number or special character."
        )


def create_access_token(
    subject: str,
    role: str,
    email: str,
    expires_delta: Optional[timedelta] = None,
    extra_claims: Optional[Dict[str, Any]] = None,
) -> str:
    """Creates a signed JWT access token with a unique jti identifier for revocation."""
    now = datetime.now(timezone.utc)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=DEFAULT_ACCESS_TOKEN_EXPIRE_MINUTES)

    jti = uuid.uuid4().hex
    claims = {
        "sub": subject,
        "email": email,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
        "jti": jti,
    }
    if extra_claims:
        claims.update(extra_claims)

    return jwt.encode(claims, settings.SECRET_KEY, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> Dict[str, Any]:
    """
    Decodes and cryptographically verifies a JWT access token.
    Checks signature, expiration, and revocation status.
    """
    try:
        payload = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=[JWT_ALGORITHM],
            options={"require": ["exp", "sub", "jti"]}
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Check if token has been revoked
    jti = payload.get("jti")
    if is_token_revoked(jti):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has been revoked.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return payload


def revoke_token(jti: str) -> None:
    """Adds a token's unique jti to the revocation blocklist."""
    if jti:
        _REVOKED_TOKENS.add(jti)


def is_token_revoked(jti: Optional[str]) -> bool:
    """Checks if a jti is on the revocation blocklist."""
    if not jti:
        return False
    return jti in _REVOKED_TOKENS


def clear_revoked_tokens() -> None:
    """Clears the revocation blocklist (primarily for testing)."""
    _REVOKED_TOKENS.clear()


def _get_fernet_cipher() -> Fernet:
    """Derives a deterministic 32-byte URL-safe base64 key from SECRET_KEY for Fernet."""
    key_bytes = hashlib.sha256(settings.SECRET_KEY.encode("utf-8")).digest()
    b64_key = base64.urlsafe_b64encode(key_bytes)
    return Fernet(b64_key)


def encrypt_sensitive_string(raw_text: str) -> str:
    """Encrypts sensitive evidence payload using AES/Fernet."""
    if not raw_text:
        return ""
    cipher = _get_fernet_cipher()
    return cipher.encrypt(raw_text.encode("utf-8")).decode("utf-8")


def decrypt_sensitive_string(encrypted_text: str) -> str:
    """Decrypts sensitive evidence payload."""
    if not encrypted_text:
        return ""
    cipher = _get_fernet_cipher()
    return cipher.decrypt(encrypted_text.encode("utf-8")).decode("utf-8")


def sanitize_evidence_data(data: Any) -> Any:
    """
    Recursively redacts sensitive values (passwords, auth tokens, session cookies, keys)
    from evidence payloads before database persistence.
    """
    if isinstance(data, dict):
        sanitized = {}
        for k, v in data.items():
            if SENSITIVE_REGEX.search(str(k)):
                if isinstance(v, str) and v.lower().startswith("bearer "):
                    sanitized[k] = "Bearer [REDACTED_TOKEN]"
                elif str(k).lower() in ("cookie", "set-cookie"):
                    sanitized[k] = re.sub(r'(=)[^;]+', r'=[REDACTED]', str(v))
                else:
                    sanitized[k] = "[REDACTED_SECRET]"
            else:
                sanitized[k] = sanitize_evidence_data(v)
        return sanitized
    elif isinstance(data, list):
        return [sanitize_evidence_data(item) for item in data]
    elif isinstance(data, str):
        # Redact JWTs or obvious bearer tokens in text
        if re.match(r"^eyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+$", data):
            return "[REDACTED_JWT_TOKEN]"
        return data
    return data


def validate_target_scope(base_url: str, allowed_domains: List[str]) -> bool:
    """
    Enforces that a target base_url matches an explicit domain in allowed_domains.
    Prevents scans against arbitrary unauthorized internet targets.
    """
    if not base_url or not allowed_domains:
        return False

    parsed = urlparse(base_url)
    if parsed.scheme not in ("http", "https"):
        return False

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return False

    for domain in allowed_domains:
        d = domain.lower().strip()
        if d == hostname:
            return True
        if d.startswith("*."):
            suffix = d[2:]
            if hostname == suffix or hostname.endswith("." + suffix):
                return True
    return False


def check_project_ownership(project_owner_id: str, user_id: str, user_role: str) -> bool:
    """
    Checks if user is owner of the project or an ADMIN.
    """
    if user_role.upper() == "ADMIN":
        return True
    return project_owner_id == user_id

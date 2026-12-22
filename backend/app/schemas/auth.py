"""
Authentication and Authorization Pydantic Schemas
"""
from typing import Annotated, Optional
from pydantic import BaseModel, Field, field_validator
from pydantic.functional_validators import AfterValidator
from pydantic_core import PydanticCustomError
import re
from shared.enums import UserRole
from backend.app.schemas.user import UserResponse
from backend.app.core.security import validate_password_strength

# Relaxed email type: accepts syntactically valid addresses including
# internal/reserved TLDs (.internal, .local, .test, .example) used in
# demo and lab environments. No DNS deliverability check is performed.
_EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', re.IGNORECASE)


def _validate_email_syntax(v: str) -> str:
    if not _EMAIL_RE.match(v):
        raise PydanticCustomError('value_error', 'Invalid email address format')
    return v.lower().strip()


RelaxedEmail = Annotated[str, AfterValidator(_validate_email_syntax)]


class RegisterRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=255)
    email: RelaxedEmail
    password: str = Field(..., min_length=8, max_length=128)
    role: UserRole = Field(default=UserRole.DEVELOPER)

    @field_validator("password")
    @classmethod
    def check_password_complexity(cls, v: str) -> str:
        validate_password_strength(v)
        return v

    @field_validator("role")
    @classmethod
    def disallow_admin_self_registration(cls, v: UserRole) -> UserRole:
        if v == UserRole.ADMIN:
            raise ValueError("Direct self-registration as ADMIN is prohibited. Contact an existing administrator.")
        return v


class LoginRequest(BaseModel):
    email: RelaxedEmail
    password: str = Field(..., min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserResponse


class TokenPayload(BaseModel):
    sub: str
    email: str
    role: str
    exp: int
    jti: str

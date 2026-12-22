"""
User Pydantic Schemas
Enforces email validation, secure role assignment, and password constraints.
Raw passwords are never returned in responses.
"""
from typing import Annotated, Optional
from datetime import datetime
from pydantic import BaseModel, Field, ConfigDict
from pydantic.functional_validators import AfterValidator
from pydantic_core import PydanticCustomError
import re
from shared.enums import UserRole

# Accepts syntactically valid emails incl. internal TLDs (.internal, .local)
_EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', re.IGNORECASE)


def _validate_email_syntax(v: str) -> str:
    if not _EMAIL_RE.match(v):
        raise PydanticCustomError('value_error', 'Invalid email address format')
    return v.lower().strip()


RelaxedEmail = Annotated[str, AfterValidator(_validate_email_syntax)]


class UserBase(BaseModel):
    name: str = Field(..., min_length=2, max_length=255)
    email: RelaxedEmail
    role: UserRole = Field(default=UserRole.DEVELOPER)


class UserCreate(UserBase):
    password: str = Field(..., min_length=8, description="Plaintext password to be bcrypt hashed; never stored raw.")


class UserUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=2, max_length=255)
    email: Optional[RelaxedEmail] = None
    role: Optional[UserRole] = None
    password: Optional[str] = Field(None, min_length=8)


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    email: str
    role: str
    created_at: datetime


class UserLogin(BaseModel):
    email: RelaxedEmail
    password: str

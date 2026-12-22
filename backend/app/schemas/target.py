"""
Target Pydantic Schemas
"""
from typing import List, Optional, Dict, Any
from datetime import datetime
from pydantic import BaseModel, Field, ConfigDict, model_validator
from shared.enums import EnvironmentType, TargetAuthorizationStatus


class TargetCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=255)
    base_url: Optional[str] = None
    target_url: Optional[str] = None
    project_id: Optional[str] = None
    owner_id: Optional[str] = None
    environment: EnvironmentType = Field(default=EnvironmentType.STAGING)
    authorization_status: Optional[TargetAuthorizationStatus] = None
    allowed_domains: List[str] = Field(
        ...,
        min_length=1,
        description="Explicitly authorized domains or wildcard patterns (*.domain.com)"
    )
    url_prefixes: List[str] = Field(default_factory=list)
    excluded_paths: List[str] = Field(
        default_factory=lambda: ["/logout", "/signout", "/delete-account", "/admin/wipe", "/reset-password"]
    )
    assessment_scope: Optional[Dict[str, Any]] = None
    authorization_contact: str = Field(default="")
    authorization_confirmed: bool = Field(
        default=True,
        description="Declaration that target is authorized for non-destructive security testing"
    )
    allow_production: bool = Field(
        default=False,
        description="Explicit override flag if target is production. Production is blocked by default."
    )

    @model_validator(mode="before")
    @classmethod
    def validate_urls_and_env(cls, data):
        if isinstance(data, dict):
            url = data.get("base_url") or data.get("target_url")
            if not url:
                raise ValueError("Either base_url or target_url must be provided.")
            data["base_url"] = url
            data["target_url"] = url

            # Map authorization status
            confirmed = data.get("authorization_confirmed", True)
            if "authorization_status" not in data or data["authorization_status"] is None:
                data["authorization_status"] = (
                    TargetAuthorizationStatus.APPROVED.value
                    if confirmed
                    else TargetAuthorizationStatus.PENDING.value
                )
            elif data["authorization_status"] in (
                TargetAuthorizationStatus.AUTHORIZED,
                TargetAuthorizationStatus.AUTHORIZED.value
            ):
                data["authorization_status"] = TargetAuthorizationStatus.APPROVED.value

            # Build default assessment_scope if not provided
            if not data.get("assessment_scope"):
                data["assessment_scope"] = {
                    "allowed_modes": ["FULL_AUDIT", "SURFACE_DISCOVERY", "HEADERS_AND_SSL", "CORS_AND_COOKIES"],
                    "url_prefixes": data.get("url_prefixes", []),
                    "excluded_paths": data.get("excluded_paths", ["/logout", "/signout", "/delete-account", "/admin/wipe"]),
                }
        return data


class TargetUpdate(BaseModel):
    name: Optional[str] = None
    base_url: Optional[str] = None
    target_url: Optional[str] = None
    project_id: Optional[str] = None
    owner_id: Optional[str] = None
    environment: Optional[EnvironmentType] = None
    authorization_status: Optional[TargetAuthorizationStatus] = None
    allowed_domains: Optional[List[str]] = None
    url_prefixes: Optional[List[str]] = None
    excluded_paths: Optional[List[str]] = None
    assessment_scope: Optional[Dict[str, Any]] = None
    authorization_contact: Optional[str] = None
    authorization_confirmed: Optional[bool] = None
    allow_production: Optional[bool] = None


class TargetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    project_id: Optional[str] = None
    owner_id: Optional[str] = None
    name: str
    base_url: str
    target_url: str
    environment: str
    authorization_status: str
    allowed_domains: List[str]
    url_prefixes: List[str]
    excluded_paths: List[str]
    assessment_scope: Dict[str, Any] = Field(default_factory=dict)
    authorization_contact: str
    authorization_confirmed: bool
    authorization_token: str
    created_at: datetime
    updated_at: datetime

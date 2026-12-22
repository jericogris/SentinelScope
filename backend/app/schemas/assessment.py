"""
Assessment Pydantic Schemas
"""
from typing import Optional, Dict, Any
from datetime import datetime
from pydantic import BaseModel, Field, ConfigDict, model_validator
from shared.enums import AssessmentProfile, AssessmentStatus


class AssessmentCreate(BaseModel):
    target_id: str
    project_id: Optional[str] = None
    profile: AssessmentProfile = AssessmentProfile.FULL_AUDIT
    configuration: Dict[str, Any] = Field(default_factory=dict)
    auto_approve: bool = Field(
        default=True,
        description="Whether to automatically advance through approval gate to RUNNING if caller is authorized"
    )

    @model_validator(mode="before")
    @classmethod
    def populate_config(cls, data):
        if isinstance(data, dict):
            config = data.get("configuration") or {}
            if "profile" in data and "profile" not in config:
                profile_val = data["profile"].value if hasattr(data["profile"], "value") else str(data["profile"])
                config["profile"] = profile_val
            data["configuration"] = config
        return data


class AssessmentApproveRequest(BaseModel):
    notes: Optional[str] = Field(default=None, description="Approval justifications or authorization remarks")


class AssessmentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    project_id: Optional[str] = None
    target_id: str
    started_by: Optional[str] = None
    profile: str
    status: str
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    configuration: Dict[str, Any] = Field(default_factory=dict)
    scope: Dict[str, Any] = Field(default_factory=dict)
    authorization_state: Dict[str, Any] = Field(default_factory=dict)
    findings_count: Dict[str, int] = Field(default_factory=dict)
    error_message: Optional[str] = None
    created_at: datetime
    updated_at: datetime

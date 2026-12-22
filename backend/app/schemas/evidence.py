"""
Evidence Pydantic Schemas
"""
from typing import Optional, Dict, Any
from datetime import datetime
from pydantic import BaseModel, Field, ConfigDict, model_validator
from backend.app.core.security import sanitize_evidence_data
from shared.enums import EvidenceType


class EvidenceCreate(BaseModel):
    finding_id: str
    type: EvidenceType = Field(default=EvidenceType.HTTP_TRAFFIC)
    description: Optional[str] = None
    sanitized_data: Dict[str, Any] = Field(default_factory=dict)
    screenshot_path: Optional[str] = None
    request_reference: Optional[str] = None
    response_reference: Optional[str] = None

    @model_validator(mode="before")
    @classmethod
    def sanitize_payload(cls, data):
        if isinstance(data, dict) and "sanitized_data" in data and data["sanitized_data"]:
            data["sanitized_data"] = sanitize_evidence_data(data["sanitized_data"])
        return data


class EvidenceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    finding_id: str
    type: str
    description: Optional[str] = None
    sanitized_data: Dict[str, Any] = Field(default_factory=dict)
    screenshot_path: Optional[str] = None
    request_reference: Optional[str] = None
    response_reference: Optional[str] = None
    created_at: datetime

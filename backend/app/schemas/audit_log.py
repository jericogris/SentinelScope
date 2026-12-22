"""
Audit Log Pydantic Schemas
"""
from typing import Optional, Dict, Any
from datetime import datetime
from pydantic import BaseModel, Field, ConfigDict


class AuditLogCreate(BaseModel):
    action: str = Field(..., max_length=100)
    user_id: Optional[str] = None
    target: Optional[str] = None
    target_id: Optional[str] = None
    assessment_id: Optional[str] = None
    actor: str = Field(default="system", max_length=100)
    details: Dict[str, Any] = Field(default_factory=dict)


class AuditLogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    user_id: Optional[str] = None
    action: str
    target: Optional[str] = None
    timestamp: datetime
    target_id: Optional[str] = None
    assessment_id: Optional[str] = None
    actor: str
    details: Dict[str, Any] = Field(default_factory=dict)

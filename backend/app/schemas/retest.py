"""
Retest Pydantic Schemas
"""
from typing import Optional
from datetime import datetime
from pydantic import BaseModel, Field, ConfigDict


class RetestCreate(BaseModel):
    finding_id: str
    previous_status: str
    current_status: str
    notes: Optional[str] = None
    retest_result: Optional[str] = None
    evidence: Optional[dict] = None


class RetestRecordResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    finding_id: str
    previous_status: str
    current_status: str
    tested_at: datetime
    notes: Optional[str] = None
    retest_result: Optional[str] = None
    evidence: Optional[dict] = None

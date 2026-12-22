"""
Finding Pydantic Schemas
"""
from typing import Optional, Dict, Any, List
from datetime import datetime, timezone
from pydantic import BaseModel, Field, ConfigDict, model_validator
from shared.enums import (
    SeverityLevel,
    FindingStatus,
    RemediationStatus,
    OWASPCategory,
    FindingConfidence,
)


class FindingCreate(BaseModel):
    assessment_id: str
    title: str = Field(..., max_length=255)
    description: str
    severity: SeverityLevel = Field(default=SeverityLevel.LOW)
    confidence: FindingConfidence = Field(default=FindingConfidence.HIGH)
    category: str = Field(default=OWASPCategory.A05_SECURITY_MISCONFIGURATION.value)
    rule_id: Optional[str] = None
    asvs_control: Optional[str] = None
    cvss_score: float = Field(default=0.0, ge=0.0, le=10.0)
    cvss_vector: str = Field(default="")
    status: FindingStatus = Field(default=FindingStatus.POTENTIAL_WEAKNESS)
    remediation: str = Field(default="")
    remediation_status: RemediationStatus = Field(default=RemediationStatus.OPEN)
    affected_endpoint: str = Field(default="")
    remediation_code_snippet: Optional[str] = None
    evidence: Optional[Dict[str, Any]] = None
    verification: Optional[Dict[str, Any]] = None

    @model_validator(mode="before")
    @classmethod
    def handle_aliases(cls, data):
        if isinstance(data, dict):
            if "owasp_category" in data and "category" not in data:
                data["category"] = data["owasp_category"]
            if "remediation_advice" in data and "remediation" not in data:
                data["remediation"] = data["remediation_advice"]
        return data


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    assessment_id: str
    title: str
    description: str
    severity: str
    confidence: str
    category: str
    owasp_category: str
    rule_id: Optional[str] = None
    asvs_control: Optional[str] = None
    cvss_score: float
    cvss_vector: str
    status: str
    remediation: str
    remediation_advice: str
    remediation_status: str
    affected_endpoint: str
    evidence: Optional[Dict[str, Any]] = None
    verification: Optional[Dict[str, Any]] = None
    validation: Optional[Dict[str, Any]] = None
    validation_result: Optional[Dict[str, Any]] = None
    remediation_code_snippet: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class RemediationUpdateRequest(BaseModel):
    remediation_status: RemediationStatus
    notes: Optional[str] = None


class RetestResponse(BaseModel):
    finding_id: str
    retest_result: str
    is_remediated: bool
    details: str
    evidence: Optional[Dict[str, Any]] = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

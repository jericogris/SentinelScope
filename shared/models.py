"""
Shared Pydantic domain models for SentinelScope
"""
from typing import List, Optional, Dict, Any
from datetime import datetime
from pydantic import BaseModel, Field, HttpUrl
from shared.enums import (
    SeverityLevel,
    FindingStatus,
    RemediationStatus,
    AssessmentStatus,
    AssessmentProfile,
    OWASPCategory,
    FindingConfidence,
    ValidationStatus,
    EvidenceQuality,
)


class TargetScopeConfig(BaseModel):
    allowed_domains: List[str] = Field(
        default_factory=list,
        description="Explicit list of authorized fully-qualified domain names or wildcards (*.example.com)"
    )
    url_prefixes: List[str] = Field(
        default_factory=list,
        description="Allowed path prefixes for fine-grained sub-application scoping"
    )
    excluded_paths: List[str] = Field(
        default_factory=lambda: ["/logout", "/signout", "/delete-account", "/admin/wipe"],
        description="Critical paths excluded from assessment crawl"
    )
    authorization_token: Optional[str] = Field(
        None,
        description="Unique verification token for target domain ownership proof"
    )
    authorization_contact: str = Field(
        ...,
        description="Security contact or authorization owner email/name"
    )


class HttpEvidence(BaseModel):
    endpoint: str
    method: str = "GET"
    request_headers: Dict[str, str] = Field(default_factory=dict)
    request_body: Optional[str] = None
    response_status: int
    response_headers: Dict[str, str] = Field(default_factory=dict)
    response_snippet: Optional[str] = None
    extracted_token_or_proof: Optional[str] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class VerificationDetails(BaseModel):
    is_verified: bool
    confirmation_method: str
    attempt_count: int = 1
    proof_details: str
    reproducible_curl: Optional[str] = None


class ValidationResult(BaseModel):
    """
    Evidence-First Validation Result.
    Records the outcome, confidence, evidence quality, repeatability, and explanation.
    """
    result: ValidationStatus
    confidence: FindingConfidence = FindingConfidence.HIGH
    evidence: Optional[Any] = None
    explanation: str
    validator: str = "ValidationEngine"
    timestamp: datetime = Field(default_factory=datetime.utcnow)

    # Detailed criteria breakdown
    repeatability: bool = False
    affected_endpoint: Optional[str] = None
    expected_security_condition: Optional[str] = None
    evidence_quality: EvidenceQuality = EvidenceQuality.MISSING
    false_positive_indicators: List[str] = Field(default_factory=list)
    attempt_count: int = 1
    details: Dict[str, Any] = Field(default_factory=dict)


class FindingBase(BaseModel):
    title: str
    description: str
    owasp_category: OWASPCategory
    rule_id: Optional[str] = None
    asvs_control: Optional[str] = None
    cvss_score: float
    cvss_vector: str
    severity: SeverityLevel
    confidence: FindingConfidence = FindingConfidence.HIGH
    status: FindingStatus = FindingStatus.POTENTIAL_WEAKNESS
    remediation_status: RemediationStatus = RemediationStatus.OPEN
    affected_endpoint: str
    evidence: Optional[HttpEvidence] = None
    verification: Optional[VerificationDetails] = None
    validation_result: Optional[ValidationResult] = None
    remediation_advice: str
    remediation_code_snippet: Optional[str] = None

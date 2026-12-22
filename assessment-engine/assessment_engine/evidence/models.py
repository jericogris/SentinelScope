"""
Evidence Models
===============
Typed, schema-enforced Pydantic models for every evidence type produced
by the SentinelScope assessment engine.

Each model is *engine-layer only* – it is independent of the database ORM
and can be serialised, logged, or handed to EvidenceStorage without
modification.

Evidence types
--------------
HttpMetadataEvidence      – request / response metadata (sanitized)
SanitizedRequestEvidence  – verbatim sanitized HTTP request snapshot
SanitizedResponseEvidence – verbatim sanitized HTTP response snapshot
ScreenshotEvidence        – Playwright screenshot reference
EndpointMetadataEvidence  – discovered endpoint properties
RuleOutputEvidence        – raw output of a SecurityRule check
ValidationResultEvidence  – output of the ValidationEngine

All types share EvidenceBase which records:
    - evidence_id    (uuid4)
    - assessment_id  (provenance – must be set before storage)
    - finding_id     (provenance – may be set later)
    - collected_at   (UTC timestamp)
    - collector      (which class / rule produced this evidence)
    - size_bytes     (computed at serialisation time)
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from enum import Enum

from pydantic import BaseModel, Field, model_validator


# ---------------------------------------------------------------------------
# Evidence type enum (extends shared EvidenceType without import cycles)
# ---------------------------------------------------------------------------

class EvidenceKind(str, Enum):
    HTTP_METADATA = "http_metadata"
    SANITIZED_REQUEST = "sanitized_request"
    SANITIZED_RESPONSE = "sanitized_response"
    SCREENSHOT = "screenshot"
    ENDPOINT_METADATA = "endpoint_metadata"
    RULE_OUTPUT = "rule_output"
    VALIDATION_RESULT = "validation_result"


# ---------------------------------------------------------------------------
# Provenance / base
# ---------------------------------------------------------------------------

class EvidenceProvenance(BaseModel):
    """Mandatory provenance that links evidence to an assessment and collector."""
    assessment_id: str = Field(..., description="UUID of the assessment that produced this evidence")
    finding_id: Optional[str] = Field(None, description="UUID of the finding this evidence supports (may be set post-collection)")
    collector: str = Field(..., description="Dotted-path class or rule name that created this evidence")
    collected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class EvidenceBase(BaseModel):
    """Common base for all evidence types."""
    evidence_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    kind: EvidenceKind
    provenance: EvidenceProvenance
    # Human-readable description of *why* this evidence is relevant
    description: str = ""
    # Byte-length estimate computed from JSON serialisation
    size_bytes: int = 0

    def compute_size(self) -> "EvidenceBase":
        """Updates size_bytes based on current model JSON. Call before storage."""
        self.size_bytes = len(self.model_dump_json())
        return self


# ---------------------------------------------------------------------------
# HTTP Metadata Evidence
# ---------------------------------------------------------------------------

class HttpMetadataEvidence(EvidenceBase):
    """Sanitized HTTP request + response metadata pair."""
    kind: EvidenceKind = EvidenceKind.HTTP_METADATA
    url: str
    method: str
    request_headers: Dict[str, str] = Field(default_factory=dict)
    request_params: Optional[Dict[str, str]] = None
    response_status: int
    response_headers: Dict[str, str] = Field(default_factory=dict)
    content_type: Optional[str] = None
    # Sanitized, size-limited body snippets
    request_body_snippet: Optional[str] = None
    response_body_snippet: Optional[str] = None
    # Curl-style reproduction command (credentials already redacted)
    reproducible_request: Optional[str] = None


# ---------------------------------------------------------------------------
# Sanitized Request / Response Evidence (separate for large captures)
# ---------------------------------------------------------------------------

class SanitizedRequestEvidence(EvidenceBase):
    """Full sanitized HTTP request snapshot."""
    kind: EvidenceKind = EvidenceKind.SANITIZED_REQUEST
    method: str
    url: str
    headers: Dict[str, str] = Field(default_factory=dict)
    params: Optional[Dict[str, str]] = None
    body_snippet: Optional[str] = None


class SanitizedResponseEvidence(EvidenceBase):
    """Full sanitized HTTP response snapshot."""
    kind: EvidenceKind = EvidenceKind.SANITIZED_RESPONSE
    status_code: int
    content_type: Optional[str] = None
    headers: Dict[str, str] = Field(default_factory=dict)
    body_snippet: Optional[str] = None


# ---------------------------------------------------------------------------
# Screenshot Evidence
# ---------------------------------------------------------------------------

class ScreenshotEvidence(EvidenceBase):
    """Browser screenshot captured by Playwright."""
    kind: EvidenceKind = EvidenceKind.SCREENSHOT
    storage_path: str = Field(..., description="Path returned by EvidenceStorage.save_screenshot()")
    storage_backend: str = "local"
    url_at_capture: str
    # Viewport dimensions at capture time
    viewport_width: int = 1280
    viewport_height: int = 800
    mime_type: str = "image/png"
    # Size of the raw screenshot file in bytes
    file_size_bytes: int = 0


# ---------------------------------------------------------------------------
# Endpoint Metadata Evidence
# ---------------------------------------------------------------------------

class EndpointMetadataEvidence(EvidenceBase):
    """Properties of a discovered HTTP endpoint."""
    kind: EvidenceKind = EvidenceKind.ENDPOINT_METADATA
    url: str
    method: str
    source: str  # EndpointSource enum value
    status_code: Optional[int] = None
    content_type: Optional[str] = None
    authentication_required: bool = False
    parameters: List[str] = Field(default_factory=list)
    technologies: List[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Rule Output Evidence
# ---------------------------------------------------------------------------

class RuleOutputEvidence(EvidenceBase):
    """Raw result emitted by a SecurityRule check."""
    kind: EvidenceKind = EvidenceKind.RULE_OUTPUT
    rule_id: str
    rule_name: str
    owasp_category: str
    rule_status: str  # PASS / FAIL / NOT_APPLICABLE / ERROR
    # Specific data the rule collected – already sanitized by the rule itself
    rule_data: Dict[str, Any] = Field(default_factory=dict)
    # Free-text explanation from the rule
    rule_explanation: str = ""


# ---------------------------------------------------------------------------
# Validation Result Evidence
# ---------------------------------------------------------------------------

class ValidationResultEvidence(EvidenceBase):
    """Output of the Evidence-First Validation Gate."""
    kind: EvidenceKind = EvidenceKind.VALIDATION_RESULT
    validation_status: str           # CONFIRMED / REJECTED / NEEDS_REVIEW
    confidence: str                  # HIGH / MEDIUM / LOW
    evidence_quality: str            # HIGH / ACCEPTABLE / INSUFFICIENT / MISSING
    repeatability: bool = False
    attempt_count: int = 1
    explanation: str = ""
    false_positive_indicators: List[str] = Field(default_factory=list)
    # Any additional numeric / structured data from the validation run
    details: Dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Convenience union type
# ---------------------------------------------------------------------------

AnyEvidence = (
    HttpMetadataEvidence
    | SanitizedRequestEvidence
    | SanitizedResponseEvidence
    | ScreenshotEvidence
    | EndpointMetadataEvidence
    | RuleOutputEvidence
    | ValidationResultEvidence
)

"""
Assessment Engine – Evidence Package
=====================================
Public exports:

    EvidenceSanitizer   – redact secrets before persistence
    EvidenceCollector   – build + persist all evidence types for a finding
    EvidenceStorage     – abstract storage interface
    LocalEvidenceStorage – local filesystem implementation
    NullEvidenceStorage  – in-memory no-op for tests
    EvidenceStorageFactory – backend selector
    EvidenceSizeError   – raised when an evidence record is too large
    EvidenceStorageError – raised on backend failures
    SENSITIVE_HEADERS   – frozenset of header names that must always be redacted
"""
from assessment_engine.evidence.sanitizer import EvidenceSanitizer, SENSITIVE_HEADERS
from assessment_engine.evidence.collector import EvidenceCollector
from assessment_engine.evidence.storage import (
    EvidenceStorage,
    LocalEvidenceStorage,
    NullEvidenceStorage,
    EvidenceStorageFactory,
    EvidenceSizeError,
    EvidenceStorageError,
    EvidenceNotFoundError,
)
from assessment_engine.evidence.models import (
    EvidenceKind,
    EvidenceProvenance,
    EvidenceBase,
    HttpMetadataEvidence,
    SanitizedRequestEvidence,
    SanitizedResponseEvidence,
    ScreenshotEvidence,
    EndpointMetadataEvidence,
    RuleOutputEvidence,
    ValidationResultEvidence,
)

__all__ = [
    # Core
    "EvidenceSanitizer",
    "EvidenceCollector",
    "SENSITIVE_HEADERS",
    # Storage
    "EvidenceStorage",
    "LocalEvidenceStorage",
    "NullEvidenceStorage",
    "EvidenceStorageFactory",
    "EvidenceSizeError",
    "EvidenceStorageError",
    "EvidenceNotFoundError",
    # Models
    "EvidenceKind",
    "EvidenceProvenance",
    "EvidenceBase",
    "HttpMetadataEvidence",
    "SanitizedRequestEvidence",
    "SanitizedResponseEvidence",
    "ScreenshotEvidence",
    "EndpointMetadataEvidence",
    "RuleOutputEvidence",
    "ValidationResultEvidence",
]

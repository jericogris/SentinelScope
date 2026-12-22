"""
Base Analyzer Abstraction & Candidate Finding Model
"""
from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field
import httpx

from shared.enums import (
    OWASPCategory,
    SeverityLevel,
    FindingStatus,
    RemediationStatus,
    FindingConfidence,
)
from shared.models import HttpEvidence, VerificationDetails, ValidationResult
from shared.cvss import calculate_cvss31
from assessment_engine.core.scope_guard import ScopeGuard


class CandidateFinding(BaseModel):
    title: str
    description: str
    owasp_category: OWASPCategory
    rule_id: Optional[str] = None
    asvs_control: Optional[str] = None
    cvss_metrics: Dict[str, str] = Field(
        default_factory=lambda: {
            "AV": "N", "AC": "L", "PR": "N", "UI": "N",
            "S": "U", "C": "N", "I": "N", "A": "N"
        }
    )
    cvss_score: float = 0.0
    cvss_vector: str = ""
    severity: SeverityLevel = SeverityLevel.LOW
    confidence: FindingConfidence = FindingConfidence.HIGH
    status: FindingStatus = FindingStatus.POTENTIAL_WEAKNESS
    remediation_status: RemediationStatus = RemediationStatus.OPEN
    affected_endpoint: str
    evidence: Optional[Any] = None
    verification: Optional[VerificationDetails] = None
    validation_result: Optional[ValidationResult] = None
    remediation_advice: str = ""
    remediation_code_snippet: Optional[str] = None
    verification_probe_info: Optional[Dict[str, Any]] = None

    def finalize_cvss(self):
        """Calculates CVSS 3.1 base score, severity, and canonical vector from cvss_metrics."""
        score, sev, vector = calculate_cvss31(self.cvss_metrics)
        self.cvss_score = score
        self.severity = sev
        self.cvss_vector = vector


class BaseAnalyzer(ABC):
    name: str = "BaseAnalyzer"
    description: str = "Base security weakness analyzer"
    category: OWASPCategory = OWASPCategory.A05_SECURITY_MISCONFIGURATION

    @abstractmethod
    async def analyze(
        self,
        target_url: str,
        client: httpx.AsyncClient,
        scope_guard: ScopeGuard,
        context: Dict[str, Any]
    ) -> List[CandidateFinding]:
        """
        Executes non-destructive inspection on target_url.
        Returns candidate findings for two-phase validation.
        """
        pass

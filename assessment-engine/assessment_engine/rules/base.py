"""
SecurityRule Base Interface
Defines the standard contract for all modular security assessment rules.
"""
from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
import time
import logging

from shared.enums import (
    SeverityLevel,
    FindingConfidence,
    OWASPCategory,
    FindingStatus,
    RuleStatus,
)
from assessment_engine.rules.models import (
    AssessmentContext,
    RuleEvaluationResult,
    RuleMetadata,
    utcnow,
)
from assessment_engine.core.base_analyzer import CandidateFinding

logger = logging.getLogger("sentinelscope.rules.base")


class SecurityRule(ABC):
    """
    Common abstract interface for all SentinelScope security evaluation rules.

    Each concrete rule defines:
    - rule_id: Unique string identifier (e.g. "RULE-SEC-001")
    - name: Human-readable title
    - description: Comprehensive explanation of what the rule audits
    - category: Vulnerability classification domain
    - owasp_category: OWASP Top 10 category mapping
    - severity: Default SeverityLevel
    - confidence: Default FindingConfidence
    - prerequisites: List of required context prerequisites (e.g. ["http_responses", "https"])
    - remediation: Standard remediation guidance
    - evidence_requirements: Required evidence fields
    """

    rule_id: str
    name: str
    description: str
    category: str
    owasp_category: OWASPCategory
    severity: SeverityLevel
    confidence: FindingConfidence
    prerequisites: List[str] = []
    remediation: str = ""
    evidence_requirements: List[str] = []
    is_passive: bool = True
    enabled_by_default: bool = True

    def get_metadata(self) -> RuleMetadata:
        """Returns the declarative metadata representation of the rule."""
        return RuleMetadata(
            rule_id=self.rule_id,
            name=self.name,
            description=self.description,
            category=self.category,
            owasp_category=self.owasp_category,
            severity=self.severity,
            confidence=self.confidence,
            prerequisites=self.prerequisites,
            remediation=self.remediation,
            evidence_requirements=self.evidence_requirements,
            is_passive=self.is_passive,
            enabled_by_default=self.enabled_by_default,
        )

    def evaluate(self, context: AssessmentContext) -> RuleEvaluationResult:
        """
        Executes the rule check with defensive error isolation and timing measurement.
        Guarantees that the rule always returns PASS, FAIL, NOT_APPLICABLE, or ERROR.
        """
        start_time = time.monotonic()

        # 1. Prerequisite verification
        for prereq in self.prerequisites:
            if prereq == "http_responses" and not context.http_responses and not context.get_all_headers():
                return self._create_result(
                    status=RuleStatus.NOT_APPLICABLE,
                    message=f"Rule prerequisite '{prereq}' not satisfied: No HTTP response data available.",
                    execution_time_ms=(time.monotonic() - start_time) * 1000,
                )
            if prereq == "https" and not context.is_https():
                return self._create_result(
                    status=RuleStatus.NOT_APPLICABLE,
                    message="Rule prerequisite 'https' not satisfied: Target base URL is not HTTPS.",
                    execution_time_ms=(time.monotonic() - start_time) * 1000,
                )
            if prereq == "cookies" and not context.get_cookies():
                return self._create_result(
                    status=RuleStatus.NOT_APPLICABLE,
                    message="Rule prerequisite 'cookies' not satisfied: No cookies were observed.",
                    execution_time_ms=(time.monotonic() - start_time) * 1000,
                )
            if prereq == "forms" and not context.get_forms():
                return self._create_result(
                    status=RuleStatus.NOT_APPLICABLE,
                    message="Rule prerequisite 'forms' not satisfied: No HTML forms were discovered.",
                    execution_time_ms=(time.monotonic() - start_time) * 1000,
                )

        # 2. Execute concrete rule logic
        try:
            result = self.check(context)
            result.execution_time_ms = round((time.monotonic() - start_time) * 1000, 2)
            return result
        except Exception as e:
            logger.exception(f"Error executing rule {self.rule_id} ({self.name}): {e}")
            return self._create_result(
                status=RuleStatus.ERROR,
                message=f"Execution error in rule {self.rule_id}: {str(e)}",
                error_detail=str(e),
                execution_time_ms=(time.monotonic() - start_time) * 1000,
            )

    @abstractmethod
    def check(self, context: AssessmentContext) -> RuleEvaluationResult:
        """
        Subclasses must implement check() to perform their specific passive evaluation.
        Must return a RuleEvaluationResult with status PASS, FAIL, or NOT_APPLICABLE.
        """
        raise NotImplementedError

    def create_candidate_finding(
        self,
        title: str,
        description: str,
        affected_endpoint: str,
        evidence: Optional[Any] = None,
        remediation_advice: Optional[str] = None,
        remediation_code_snippet: Optional[str] = None,
        cvss_metrics: Optional[Dict[str, str]] = None,
    ) -> CandidateFinding:
        """
        Helper to construct a CandidateFinding.
        CRITICAL: A finding is NEVER automatically confirmed upon rule failure;
        it is strictly initialized with status = POTENTIAL_WEAKNESS for subsequent verification.
        """
        # Resolve ASVS mapping from taxonomy if available
        asvs_ctrl = None
        try:
            from shared.taxonomy import default_taxonomy
            mapping = default_taxonomy.get_mapping(self.rule_id)
            if mapping:
                asvs_ctrl = mapping.asvs_control
        except Exception:
            pass

        finding = CandidateFinding(
            title=title,
            description=description,
            owasp_category=self.owasp_category,
            rule_id=self.rule_id,
            asvs_control=asvs_ctrl,
            severity=self.severity,
            confidence=self.confidence,
            status=FindingStatus.POTENTIAL_WEAKNESS,  # Strictly potential weakness until verified
            affected_endpoint=affected_endpoint,
            evidence=evidence,
            remediation_advice=remediation_advice or self.remediation,
            remediation_code_snippet=remediation_code_snippet,
            cvss_metrics=cvss_metrics or {
                "AV": "N", "AC": "L", "PR": "N", "UI": "N",
                "S": "U", "C": "N", "I": "N", "A": "N"
            }
        )
        finding.finalize_cvss()
        return finding

    def _create_result(
        self,
        status: RuleStatus,
        message: str,
        findings: Optional[List[CandidateFinding]] = None,
        evidence: Optional[Dict[str, Any]] = None,
        error_detail: Optional[str] = None,
        execution_time_ms: float = 0.0,
    ) -> RuleEvaluationResult:
        """Constructs a standard RuleEvaluationResult."""
        return RuleEvaluationResult(
            rule_id=self.rule_id,
            rule_name=self.name,
            status=status,
            message=message,
            severity=self.severity,
            confidence=self.confidence,
            owasp_category=self.owasp_category,
            findings=findings or [],
            evidence=evidence,
            error_detail=error_detail,
            execution_time_ms=round(execution_time_ms, 2),
            evaluated_at=utcnow(),
        )

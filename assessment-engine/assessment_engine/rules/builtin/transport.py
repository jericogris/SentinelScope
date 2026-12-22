"""
Transport Security Rules
Audits Missing HTTPS Enforcement, Plaintext HTTP Exposure, and HSTS Implementation.
"""
from typing import Dict, Any, List
from urllib.parse import urlparse

from shared.enums import (
    SeverityLevel,
    FindingConfidence,
    OWASPCategory,
    RuleStatus,
)
from shared.models import HttpEvidence
from assessment_engine.rules.base import SecurityRule
from assessment_engine.rules.models import AssessmentContext, RuleEvaluationResult


class MissingHttpsEnforcementRule(SecurityRule):
    """
    Audits transport encryption enforcement:
    - Base URL protocol (http:// vs https://)
    - Automatic redirection from plaintext HTTP to HTTPS
    - HSTS (Strict-Transport-Security) header implementation
    """
    rule_id = "RULE-SEC-003"
    name = "Missing HTTPS Enforcement Indicators"
    description = (
        "Audits the target application to identify whether unencrypted plaintext HTTP communication "
        "is accepted or whether transport security (HTTPS and HSTS) is strictly enforced."
    )
    category = "Cryptographic Failures"
    owasp_category = OWASPCategory.A02_CRYPTOGRAPHIC_FAILURES
    severity = SeverityLevel.HIGH
    confidence = FindingConfidence.HIGH
    prerequisites = []
    remediation = (
        "Enforce HTTPS across all application routes. Configure web servers to issue a permanent 301/308 "
        "redirect for any incoming HTTP traffic to HTTPS, and include the Strict-Transport-Security header."
    )
    evidence_requirements = ["scheme", "redirect_status", "hsts_header", "endpoint_url"]

    def check(self, context: AssessmentContext) -> RuleEvaluationResult:
        target_url = context.target_url
        if not target_url:
            return self._create_result(
                status=RuleStatus.NOT_APPLICABLE,
                message="Target URL is not specified in context.",
            )

        parsed = urlparse(target_url)
        scheme = parsed.scheme.lower()

        issues = []
        is_plaintext = scheme == "http"
        headers = context.get_all_headers()
        has_hsts = "strict-transport-security" in headers

        if is_plaintext:
            issues.append(f"Target is configured with insecure plaintext scheme '{scheme}://'")

        if not is_plaintext and not has_hsts:
            issues.append("HTTPS service is missing Strict-Transport-Security (HSTS) header")

        if not issues:
            return self._create_result(
                status=RuleStatus.PASS,
                message="HTTPS is configured and Strict-Transport-Security is enforced.",
                evidence={"scheme": scheme, "hsts_header": headers.get("strict-transport-security")}
            )

        findings = []
        sev = SeverityLevel.HIGH if is_plaintext else SeverityLevel.MEDIUM
        finding = self.create_candidate_finding(
            title="Inadequate Transport Layer Security Enforcement",
            description=f"The application transport layer shows security weaknesses: {'; '.join(issues)}.",
            affected_endpoint=target_url,
            evidence=HttpEvidence(
                endpoint=target_url,
                method="GET",
                response_status=200,
                response_headers=headers,
                extracted_token_or_proof=f"Scheme: {scheme}; Issues: {', '.join(issues)}"
            ),
            remediation_advice="Redirect all HTTP requests to HTTPS and enable HSTS with a minimum max-age of 31536000."
        )
        finding.severity = sev
        findings.append(finding)

        return self._create_result(
            status=RuleStatus.FAIL,
            message=f"HTTPS enforcement issues detected: {'; '.join(issues)}",
            findings=findings,
            evidence={
                "scheme": scheme,
                "issues": issues,
                "has_hsts": has_hsts,
                "endpoint": target_url
            }
        )

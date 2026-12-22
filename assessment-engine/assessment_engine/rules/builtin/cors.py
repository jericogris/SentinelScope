"""
Cross-Origin Resource Sharing (CORS) Security Rules
Audits Insecure CORS Configurations (Wildcards, Null Origins, Credentials with Wildcard).
"""
from typing import Dict, Any, List

from shared.enums import (
    SeverityLevel,
    FindingConfidence,
    OWASPCategory,
    RuleStatus,
)
from shared.models import HttpEvidence
from assessment_engine.rules.base import SecurityRule
from assessment_engine.rules.models import AssessmentContext, RuleEvaluationResult


class InsecureCorsConfigurationRule(SecurityRule):
    """
    Audits CORS response headers for risky misconfigurations:
    - Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true
    - Access-Control-Allow-Origin: null
    - Wildcard origin reflection on authenticated endpoints
    """
    rule_id = "RULE-SEC-005"
    name = "Insecure CORS Configuration Indicators"
    description = (
        "Evaluates Cross-Origin Resource Sharing (CORS) headers to ensure the application "
        "does not allow arbitrary external origins to access authenticated data or execute cross-origin requests."
    )
    category = "Security Misconfiguration"
    owasp_category = OWASPCategory.A05_SECURITY_MISCONFIGURATION
    severity = SeverityLevel.MEDIUM
    confidence = FindingConfidence.HIGH
    prerequisites = ["http_responses"]
    remediation = (
        "Avoid using wildcard '*' for Access-Control-Allow-Origin when sensitive data is handled. "
        "Never reflect untrusted Origin headers or return 'null' origin with credentials. Maintain an explicit allowlist."
    )
    evidence_requirements = ["cors_headers", "allow_origin", "allow_credentials", "endpoint_url"]

    def check(self, context: AssessmentContext) -> RuleEvaluationResult:
        headers = context.get_all_headers()
        if not headers:
            return self._create_result(
                status=RuleStatus.NOT_APPLICABLE,
                message="No HTTP response headers available to inspect CORS.",
            )

        cors_keys = [k for k in headers if k.startswith("access-control-")]
        if not cors_keys:
            return self._create_result(
                status=RuleStatus.NOT_APPLICABLE,
                message="No CORS response headers (Access-Control-*) were observed.",
            )

        allow_origin = headers.get("access-control-allow-origin", "").strip()
        allow_credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
        allow_methods = headers.get("access-control-allow-methods", "")

        issues = []
        target_url = context.target_url or "target"

        # 1. Wildcard + Credentials
        if allow_origin == "*" and allow_credentials:
            issues.append("Access-Control-Allow-Origin: * is configured with Access-Control-Allow-Credentials: true")

        # 2. Null Origin
        if allow_origin.lower() == "null":
            issues.append("Access-Control-Allow-Origin is set to 'null' (allows sandbox document and local file bypass)")

        # 3. Excessive wildcard on API endpoint
        if allow_origin == "*" and any(k in target_url.lower() for k in ["/api", "/admin", "/account", "/user"]):
            issues.append(f"Wildcard '*' Access-Control-Allow-Origin on sensitive endpoint path '{target_url}'")

        if not issues:
            return self._create_result(
                status=RuleStatus.PASS,
                message=f"CORS headers are appropriately configured (Origin: '{allow_origin}').",
                evidence={"allow_origin": allow_origin, "allow_credentials": allow_credentials}
            )

        findings = []
        sev = SeverityLevel.HIGH if allow_credentials and allow_origin in ("*", "null") else SeverityLevel.MEDIUM
        finding = self.create_candidate_finding(
            title="Insecure Cross-Origin Resource Sharing (CORS) Policy",
            description=f"Insecure CORS policy detected on {target_url}: {'; '.join(issues)}.",
            affected_endpoint=target_url,
            evidence=HttpEvidence(
                endpoint=target_url,
                method="GET",
                response_status=200,
                response_headers={k: headers[k] for k in cors_keys},
                extracted_token_or_proof=f"CORS Issues: {'; '.join(issues)}"
            ),
            remediation_advice="Configure an explicit allowlist of trusted origins rather than wildcards or null reflection."
        )
        finding.severity = sev
        findings.append(finding)

        return self._create_result(
            status=RuleStatus.FAIL,
            message=f"Insecure CORS indicators detected: {'; '.join(issues)}",
            findings=findings,
            evidence={
                "allow_origin": allow_origin,
                "allow_credentials": allow_credentials,
                "allow_methods": allow_methods,
                "issues": issues,
                "endpoint": target_url
            }
        )

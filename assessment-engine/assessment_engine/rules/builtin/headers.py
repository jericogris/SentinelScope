"""
Header Security Rules
Audits Missing Security Headers and Information Disclosure through HTTP Response Headers.
"""
from typing import Dict, Any, List
import re

from shared.enums import (
    SeverityLevel,
    FindingConfidence,
    OWASPCategory,
    RuleStatus,
)
from shared.models import HttpEvidence
from assessment_engine.rules.base import SecurityRule
from assessment_engine.rules.models import AssessmentContext, RuleEvaluationResult


class MissingSecurityHeadersRule(SecurityRule):
    """
    Audits the presence of essential HTTP defensive security headers:
    - Strict-Transport-Security (HSTS) on HTTPS endpoints
    - Content-Security-Policy (CSP)
    - X-Frame-Options (Clickjacking mitigation)
    - X-Content-Type-Options (MIME-sniffing prevention)
    - Referrer-Policy
    """
    rule_id = "RULE-SEC-001"
    name = "Missing Security Headers"
    description = (
        "Evaluates whether HTTP response headers include industry-standard defensive controls "
        "such as HSTS, Content-Security-Policy, X-Frame-Options, and X-Content-Type-Options."
    )
    category = "Security Misconfiguration"
    owasp_category = OWASPCategory.A05_SECURITY_MISCONFIGURATION
    severity = SeverityLevel.LOW
    confidence = FindingConfidence.HIGH
    prerequisites = ["http_responses"]
    remediation = (
        "Configure the web server or reverse proxy (e.g. Nginx, Cloudflare, Caddy) to emit "
        "Strict-Transport-Security, Content-Security-Policy, X-Frame-Options: DENY, and "
        "X-Content-Type-Options: nosniff on all HTTP responses."
    )
    evidence_requirements = ["response_headers", "missing_headers", "endpoint_url"]

    RECOMMENDED_HEADERS = {
        "content-security-policy": "Restricts execution of untrusted scripts and resources to mitigate XSS.",
        "x-frame-options": "Protects against clickjacking attacks by forbidding external framing.",
        "x-content-type-options": "Prevents MIME-sniffing execution by enforcing declared Content-Type.",
        "referrer-policy": "Governs how much referrer information should be included with requests.",
    }

    def check(self, context: AssessmentContext) -> RuleEvaluationResult:
        headers = context.get_all_headers()
        if not headers:
            return self._create_result(
                status=RuleStatus.NOT_APPLICABLE,
                message="No HTTP response headers available to evaluate.",
            )

        missing: List[str] = []
        is_https = context.is_https()

        # Check HSTS if endpoint is HTTPS
        if is_https and "strict-transport-security" not in headers:
            missing.append("strict-transport-security")

        for header_name in self.RECOMMENDED_HEADERS:
            if header_name not in headers:
                missing.append(header_name)

        target_url = context.target_url or "target"

        if not missing:
            return self._create_result(
                status=RuleStatus.PASS,
                message="All critical security headers are properly present and configured.",
                evidence={"present_headers": list(headers.keys())}
            )

        # Build candidate findings (marked strictly as POTENTIAL_WEAKNESS)
        findings = []
        for h in missing:
            explanation = "Enforces HTTPS connections and eliminates SSL stripping." if h == "strict-transport-security" else self.RECOMMENDED_HEADERS.get(h, "")
            sev = SeverityLevel.MEDIUM if h in ("strict-transport-security", "content-security-policy") else SeverityLevel.LOW
            
            finding = self.create_candidate_finding(
                title=f"Missing Security Header: {h.title()}",
                description=f"The HTTP response from {target_url} is missing the recommended '{h}' security header. {explanation}",
                affected_endpoint=target_url,
                evidence=HttpEvidence(
                    endpoint=target_url,
                    method="GET",
                    response_status=200,
                    response_headers=headers,
                    extracted_token_or_proof=f"Missing: {h}"
                ),
                remediation_advice=f"Add '{h}' to the web server configuration.",
                remediation_code_snippet=f"# Example Nginx:\nadd_header {h.title()} \"...\" always;"
            )
            finding.severity = sev
            findings.append(finding)

        return self._create_result(
            status=RuleStatus.FAIL,
            message=f"Missing {len(missing)} security header(s): {', '.join(missing)}",
            findings=findings,
            evidence={
                "missing_headers": missing,
                "observed_headers": headers,
                "endpoint": target_url,
            }
        )


class HeaderInformationDisclosureRule(SecurityRule):
    """
    Audits HTTP headers for leakage of underlying operating systems,
    web server versions, framework identities, and internal runtimes.
    """
    rule_id = "RULE-SEC-004"
    name = "Information Disclosure Through Headers"
    description = (
        "Inspects HTTP response headers for disclosure of server technologies, exact software versions, "
        "and runtime framework identifiers (e.g. Server, X-Powered-By, X-AspNet-Version)."
    )
    category = "Information Disclosure"
    owasp_category = OWASPCategory.A05_SECURITY_MISCONFIGURATION
    severity = SeverityLevel.LOW
    confidence = FindingConfidence.HIGH
    prerequisites = ["http_responses"]
    remediation = (
        "Suppress or strip banner and framework disclosure headers (e.g. server_tokens off in Nginx, "
        "ServerSignature Off in Apache, app.disable('x-powered-by') in Express)."
    )
    evidence_requirements = ["disclosing_headers", "revealed_values", "endpoint_url"]

    DISCLOSURE_HEADERS = [
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "x-runtime",
        "x-version",
        "x-generator",
    ]

    VERSION_REGEX = re.compile(r"[\d]+\.[\d]+(\.[\d]+)?")

    def check(self, context: AssessmentContext) -> RuleEvaluationResult:
        headers = context.get_all_headers()
        if not headers:
            return self._create_result(
                status=RuleStatus.NOT_APPLICABLE,
                message="No HTTP response headers available to evaluate.",
            )

        disclosures = {}
        for h in self.DISCLOSURE_HEADERS:
            val = headers.get(h)
            if val:
                # Always flag x-powered-by, x-aspnet-version, or Server with version details
                has_version = bool(self.VERSION_REGEX.search(val))
                if h != "server" or has_version or any(f in val.lower() for f in ["apache", "nginx", "iis", "uvicorn", "kestrel"]):
                    disclosures[h] = val

        target_url = context.target_url or "target"

        if not disclosures:
            return self._create_result(
                status=RuleStatus.PASS,
                message="No sensitive software banners or framework version headers disclosed.",
                evidence={"checked_headers": self.DISCLOSURE_HEADERS}
            )

        findings = []
        for h, val in disclosures.items():
            finding = self.create_candidate_finding(
                title=f"Server Technology Banner Disclosed via '{h}'",
                description=f"The server exposes software identity information via the '{h}' header: '{val}'.",
                affected_endpoint=target_url,
                evidence=HttpEvidence(
                    endpoint=target_url,
                    method="GET",
                    response_status=200,
                    response_headers={h: val},
                    extracted_token_or_proof=f"{h}: {val}"
                ),
                remediation_advice=f"Configure the web server to disable or strip the '{h}' header."
            )
            findings.append(finding)

        return self._create_result(
            status=RuleStatus.FAIL,
            message=f"Disclosed {len(disclosures)} technology header(s): {', '.join(disclosures.keys())}",
            findings=findings,
            evidence={
                "disclosed_headers": disclosures,
                "endpoint": target_url
            }
        )

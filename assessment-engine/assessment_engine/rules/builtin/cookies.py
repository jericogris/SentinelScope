"""
Cookie Security Rules
Audits Weak Cookie Security Attributes (Secure, HttpOnly, SameSite).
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


class WeakCookieAttributesRule(SecurityRule):
    """
    Audits observed cookies for critical defensive attributes:
    - 'Secure' flag to prevent plaintext transmission over HTTP
    - 'HttpOnly' flag on session cookies to prevent theft via XSS
    - 'SameSite' attribute (Strict/Lax) to mitigate Cross-Site Request Forgery
    """
    rule_id = "RULE-SEC-002"
    name = "Weak Cookie Security Attributes"
    description = (
        "Audits cookies set by the application to verify that sensitive and session tokens "
        "enforce the Secure, HttpOnly, and SameSite attributes."
    )
    category = "Session Management"
    owasp_category = OWASPCategory.A01_BROKEN_ACCESS_CONTROL
    severity = SeverityLevel.MEDIUM
    confidence = FindingConfidence.HIGH
    prerequisites = ["cookies"]
    remediation = (
        "Configure cookie serialization to append '; Secure; HttpOnly; SameSite=Lax' (or SameSite=Strict). "
        "In modern web frameworks, configure session middlewares with secure=True and httponly=True."
    )
    evidence_requirements = ["cookie_name", "missing_attributes", "endpoint_url"]

    SESSION_PATTERNS = ("session", "token", "jwt", "sid", "auth", "phpsessid", "jsessionid", "connect.sid")

    def check(self, context: AssessmentContext) -> RuleEvaluationResult:
        cookies = context.get_cookies()
        if not cookies:
            return self._create_result(
                status=RuleStatus.NOT_APPLICABLE,
                message="No cookies were observed during surface discovery.",
            )

        weak_cookies = []
        target_url = context.target_url or "target"
        is_https = context.is_https()

        for c in cookies:
            issues = []
            name_lower = c.name.lower()
            is_session = c.is_session or any(p in name_lower for p in self.SESSION_PATTERNS)

            # Check Secure flag
            if is_https and not c.secure:
                issues.append("Missing 'Secure' flag on HTTPS target")

            # Check HttpOnly flag
            if is_session and not c.httponly:
                issues.append("Session/auth cookie missing 'HttpOnly' flag (accessible to document.cookie / XSS)")

            # Check SameSite flag
            if not c.samesite:
                issues.append("Missing 'SameSite' attribute")
            elif c.samesite.lower() == "none" and not c.secure:
                issues.append("SameSite=None without Secure flag")

            if issues:
                weak_cookies.append({
                    "cookie": c,
                    "issues": issues,
                    "is_session": is_session,
                })

        if not weak_cookies:
            return self._create_result(
                status=RuleStatus.PASS,
                message=f"All {len(cookies)} observed cookie(s) enforce proper security attributes.",
                evidence={"audited_cookies": [c.name for c in cookies]}
            )

        findings = []
        for item in weak_cookies:
            c = item["cookie"]
            issues = item["issues"]
            is_sess = item["is_session"]

            sev = SeverityLevel.HIGH if (is_sess and not c.httponly) else SeverityLevel.MEDIUM
            finding = self.create_candidate_finding(
                title=f"Insecure Cookie Flags on '{c.name}'",
                description=f"Cookie '{c.name}' lacks recommended security attributes: {'; '.join(issues)}.",
                affected_endpoint=target_url,
                evidence=HttpEvidence(
                    endpoint=target_url,
                    method="GET",
                    response_status=200,
                    response_headers={},
                    extracted_token_or_proof=f"Cookie: {c.name}; Issues: {', '.join(issues)}"
                ),
                remediation_advice="Update the Set-Cookie header directives to include Secure, HttpOnly, and SameSite=Lax."
            )
            finding.severity = sev
            findings.append(finding)

        return self._create_result(
            status=RuleStatus.FAIL,
            message=f"Found {len(weak_cookies)} cookie(s) with weak or missing security attributes.",
            findings=findings,
            evidence={
                "weak_cookies": [
                    {"name": w["cookie"].name, "issues": w["issues"]}
                    for w in weak_cookies
                ],
                "endpoint": target_url
            }
        )

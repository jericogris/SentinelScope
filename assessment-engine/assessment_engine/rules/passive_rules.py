"""
Passive Assessment Rules
Defines security rules for evaluating passive discovery data without destructive payloads.
"""
from typing import List, Dict, Any, Optional
from shared.enums import SeverityLevel, OWASPCategory


class PassiveSecurityRule:
    """Base class for passive security evaluation rules."""
    rule_id: str
    title: str
    severity: SeverityLevel
    owasp_category: OWASPCategory
    description: str

    def evaluate(self, target_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        raise NotImplementedError


class MissingSecurityHeadersRule(PassiveSecurityRule):
    rule_id = "PAS-001"
    title = "Missing Critical Security Headers"
    severity = SeverityLevel.LOW
    owasp_category = OWASPCategory.A05_SECURITY_MISCONFIGURATION
    description = "Checks for the absence of HSTS, CSP, X-Frame-Options, and X-Content-Type-Options."

    RECOMMENDED_HEADERS = {
        "strict-transport-security": "Strict-Transport-Security (HSTS) prevents downgrade attacks.",
        "content-security-policy": "Content-Security-Policy (CSP) mitigates XSS and data injection.",
        "x-frame-options": "X-Frame-Options prevents clickjacking attacks.",
        "x-content-type-options": "X-Content-Type-Options: nosniff prevents MIME sniffing.",
    }

    def evaluate(self, headers: Dict[str, Optional[str]]) -> List[Dict[str, Any]]:
        findings = []
        normalized_headers = {k.lower(): v for k, v in headers.items() if v is not None}
        for h, explanation in self.RECOMMENDED_HEADERS.items():
            if h not in normalized_headers:
                findings.append({
                    "rule_id": self.rule_id,
                    "header": h,
                    "severity": self.severity.value,
                    "description": f"Missing header: {h}. {explanation}",
                })
        return findings


class InsecureCookieRule(PassiveSecurityRule):
    rule_id = "PAS-002"
    title = "Insecure Cookie Flags"
    severity = SeverityLevel.MEDIUM
    owasp_category = OWASPCategory.A01_BROKEN_ACCESS_CONTROL
    description = "Checks if session or sensitive cookies lack Secure, HttpOnly, or appropriate SameSite flags."

    def evaluate(self, cookies: List[Any]) -> List[Dict[str, Any]]:
        findings = []
        for cookie in cookies:
            name = getattr(cookie, "name", "")
            is_session = getattr(cookie, "is_session", False)
            secure = getattr(cookie, "secure", False)
            httponly = getattr(cookie, "httponly", False)
            samesite = getattr(cookie, "samesite", None)

            issues = []
            if not secure:
                issues.append("Missing Secure flag (cookie may be transmitted over plaintext HTTP)")
            if is_session and not httponly:
                issues.append("Session cookie missing HttpOnly flag (accessible to client-side scripts)")
            if not samesite or samesite.lower() == "none" and not secure:
                issues.append("SameSite attribute is None without Secure")

            if issues:
                findings.append({
                    "rule_id": self.rule_id,
                    "cookie_name": name,
                    "severity": SeverityLevel.HIGH.value if is_session and not httponly else SeverityLevel.MEDIUM.value,
                    "issues": issues,
                })
        return findings


class AuthBoundaryExposureRule(PassiveSecurityRule):
    rule_id = "PAS-003"
    title = "Exposed Authentication Boundary Without Adequate Transport Protection"
    severity = SeverityLevel.MEDIUM
    owasp_category = OWASPCategory.A07_IDENTIFICATION_AUTH_FAILURES
    description = "Identifies authentication boundaries served over plaintext HTTP or with missing CSRF protection on forms."

    def evaluate(self, forms: List[Any], base_url: str) -> List[Dict[str, Any]]:
        findings = []
        for form in forms:
            is_auth = getattr(form, "is_auth_related", False)
            has_csrf = getattr(form, "has_csrf_token", False)
            action = getattr(form, "action", "")
            method = getattr(form, "method", "GET")

            if is_auth and method == "POST" and not has_csrf:
                findings.append({
                    "rule_id": self.rule_id,
                    "form_action": action,
                    "severity": SeverityLevel.MEDIUM.value,
                    "description": f"Authentication form targeting {action} appears to lack anti-CSRF token protection.",
                })
        return findings

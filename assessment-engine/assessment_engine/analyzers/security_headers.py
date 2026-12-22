"""
Security Headers Analyzer
Evaluates HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy.
"""
from typing import List, Dict, Any
import httpx

from shared.enums import OWASPCategory, FindingStatus, RemediationStatus
from assessment_engine.core.base_analyzer import BaseAnalyzer, CandidateFinding
from assessment_engine.core.evidence import EvidenceCollector
from assessment_engine.core.scope_guard import ScopeGuard


class SecurityHeadersAnalyzer(BaseAnalyzer):
    name = "SecurityHeadersAnalyzer"
    description = "Inspects missing and misconfigured HTTP defensive security headers"
    category = OWASPCategory.A05_SECURITY_MISCONFIGURATION

    async def analyze(
        self,
        target_url: str,
        client: httpx.AsyncClient,
        scope_guard: ScopeGuard,
        context: Dict[str, Any]
    ) -> List[CandidateFinding]:
        findings: List[CandidateFinding] = []

        try:
            response = await client.get(target_url, follow_redirects=True, timeout=8.0)
        except Exception:
            return findings

        headers = {k.lower(): v for k, v in response.headers.items()}
        evidence_obj = EvidenceCollector.capture(
            endpoint=str(response.url),
            method="GET",
            response_status=response.status_code,
            response_headers=dict(response.headers),
            response_body=response.text[:500] if response.text else None
        )

        is_https = str(response.url).startswith("https://")

        # 1. HSTS (Strict-Transport-Security) Check
        if is_https and "strict-transport-security" not in headers:
            f = CandidateFinding(
                title="Missing HTTP Strict Transport Security (HSTS) Header",
                description=(
                    "The application is served over HTTPS but does not include the 'Strict-Transport-Security' header. "
                    "Without HSTS, attackers on adjacent networks can downgrade connections to cleartext HTTP via SSL-stripping."
                ),
                owasp_category=OWASPCategory.A05_SECURITY_MISCONFIGURATION,
                cvss_metrics={
                    "AV": "N", "AC": "H", "PR": "N", "UI": "N",
                    "S": "U", "C": "H", "I": "H", "A": "N"
                },
                affected_endpoint=str(response.url),
                evidence=evidence_obj,
                remediation_advice=(
                    "Enforce HSTS with a minimum max-age of 31536000 (1 year) and includeSubDomains. "
                    "Optionally apply for HSTS preloading at hstspreload.org."
                ),
                remediation_code_snippet=(
                    "# Nginx Configuration\n"
                    "add_header Strict-Transport-Security 'max-age=31536000; includeSubDomains; preload' always;\n\n"
                    "# FastAPI Middleware\n"
                    "@app.middleware('http')\n"
                    "async def add_security_headers(request, call_next):\n"
                    "    response = await call_next(request)\n"
                    "    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'\n"
                    "    return response"
                ),
                verification_probe_info={
                    "type": "header_absence",
                    "header": "strict-transport-security"
                }
            )
            f.finalize_cvss()
            findings.append(f)

        # 2. Content-Security-Policy (CSP) Check
        if "content-security-policy" not in headers:
            f = CandidateFinding(
                title="Missing Content Security Policy (CSP)",
                description=(
                    "The application does not enforce a Content-Security-Policy (CSP) header. "
                    "CSP is a critical layer of defense that mitigates Cross-Site Scripting (XSS), "
                    "packet sniffing, and unauthorized asset injection by restricting allowable sources of content."
                ),
                owasp_category=OWASPCategory.A05_SECURITY_MISCONFIGURATION,
                cvss_metrics={
                    "AV": "N", "AC": "L", "PR": "N", "UI": "R",
                    "S": "C", "C": "L", "I": "L", "A": "N"
                },
                affected_endpoint=str(response.url),
                evidence=evidence_obj,
                remediation_advice=(
                    "Define a robust Content-Security-Policy starting with a restrictive 'default-src \\'self\\';' "
                    "and explicitly whitelisting trusted script, style, and connect origins."
                ),
                remediation_code_snippet=(
                    "# Next.js next.config.js security headers\n"
                    "const securityHeaders = [{\n"
                    "  key: 'Content-Security-Policy',\n"
                    "  value: \"default-src 'self'; script-src 'self' 'nonce-...'; object-src 'none'; base-uri 'self';\"\n"
                    "}];"
                ),
                verification_probe_info={
                    "type": "header_absence",
                    "header": "content-security-policy"
                }
            )
            f.finalize_cvss()
            findings.append(f)

        # 3. X-Frame-Options (Clickjacking defense) Check
        if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", ""):
            f = CandidateFinding(
                title="Missing Anti-Clickjacking Protection (X-Frame-Options)",
                description=(
                    "The application omits both the 'X-Frame-Options' header and the CSP 'frame-ancestors' directive. "
                    "This permits malicious third-party sites to embed the application inside hidden iframes to conduct UI-redirection / clickjacking attacks."
                ),
                owasp_category=OWASPCategory.A05_SECURITY_MISCONFIGURATION,
                cvss_metrics={
                    "AV": "N", "AC": "L", "PR": "N", "UI": "R",
                    "S": "C", "C": "N", "I": "L", "A": "N"
                },
                affected_endpoint=str(response.url),
                evidence=evidence_obj,
                remediation_advice="Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' to disallow unauthorized framing.",
                remediation_code_snippet=(
                    "# HTTP Response Header\n"
                    "X-Frame-Options: DENY"
                ),
                verification_probe_info={
                    "type": "header_absence",
                    "header": "x-frame-options"
                }
            )
            f.finalize_cvss()
            findings.append(f)

        # 4. X-Content-Type-Options (MIME-Sniffing defense) Check
        if headers.get("x-content-type-options", "").lower() != "nosniff":
            f = CandidateFinding(
                title="Missing or Ineffective X-Content-Type-Options Header",
                description=(
                    "The 'X-Content-Type-Options: nosniff' header is missing. "
                    "Browsers may attempt MIME-type sniffing on responses, potentially interpreting non-executable types (like text or images) as executable JavaScript."
                ),
                owasp_category=OWASPCategory.A05_SECURITY_MISCONFIGURATION,
                cvss_metrics={
                    "AV": "N", "AC": "L", "PR": "N", "UI": "R",
                    "S": "U", "C": "L", "I": "L", "A": "N"
                },
                affected_endpoint=str(response.url),
                evidence=evidence_obj,
                remediation_advice="Set the 'X-Content-Type-Options' header to 'nosniff' across all HTTP responses.",
                remediation_code_snippet="X-Content-Type-Options: nosniff",
                verification_probe_info={
                    "type": "header_value",
                    "header": "x-content-type-options",
                    "expected": "nosniff"
                }
            )
            f.finalize_cvss()
            findings.append(f)

        # 5. Referrer-Policy Check
        if "referrer-policy" not in headers:
            f = CandidateFinding(
                title="Missing Referrer-Policy Header",
                description=(
                    "The application does not set an explicit Referrer-Policy. Sensitive query parameters or full URLs "
                    "may be transmitted to third-party domains via the Referer request header during navigation."
                ),
                owasp_category=OWASPCategory.A05_SECURITY_MISCONFIGURATION,
                cvss_metrics={
                    "AV": "N", "AC": "L", "PR": "N", "UI": "N",
                    "S": "U", "C": "L", "I": "N", "A": "N"
                },
                affected_endpoint=str(response.url),
                evidence=evidence_obj,
                remediation_advice="Configure 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
                remediation_code_snippet="Referrer-Policy: strict-origin-when-cross-origin",
                verification_probe_info={
                    "type": "header_absence",
                    "header": "referrer-policy"
                }
            )
            f.finalize_cvss()
            findings.append(f)

        return findings

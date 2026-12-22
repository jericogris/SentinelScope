"""
Cookie Security Flags Auditor
Audits Set-Cookie headers for Secure, HttpOnly, and SameSite directives.
"""
from typing import List, Dict, Any
import httpx
import re

from shared.enums import OWASPCategory, FindingStatus, RemediationStatus
from assessment_engine.core.base_analyzer import BaseAnalyzer, CandidateFinding
from assessment_engine.core.evidence import EvidenceCollector
from assessment_engine.core.scope_guard import ScopeGuard


class CookieFlagsAnalyzer(BaseAnalyzer):
    name = "CookieFlagsAnalyzer"
    description = "Audits cookies for Secure, HttpOnly, and SameSite protection flags"
    category = OWASPCategory.A07_IDENTIFICATION_AUTH_FAILURES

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

        # Extract set-cookie headers
        set_cookie_headers = response.headers.get_list("set-cookie")
        if not set_cookie_headers and "set-cookie" in response.headers:
            set_cookie_headers = [response.headers["set-cookie"]]

        if not set_cookie_headers:
            return findings

        evidence_obj = EvidenceCollector.capture(
            endpoint=str(response.url),
            method="GET",
            response_status=response.status_code,
            response_headers=dict(response.headers)
        )

        for cookie_str in set_cookie_headers:
            parts = [p.strip() for p in cookie_str.split(";")]
            if not parts:
                continue

            name_val = parts[0].split("=", 1)
            cookie_name = name_val[0]
            cookie_flags = [p.lower() for p in parts[1:]]

            has_secure = any(f == "secure" for f in cookie_flags)
            has_httponly = any(f == "httponly" for f in cookie_flags)
            samesite_flag = next((f for f in cookie_flags if f.startswith("samesite")), None)

            # Flag Missing HttpOnly
            if not has_httponly:
                f = CandidateFinding(
                    title=f"Cookie Lacks 'HttpOnly' Flag: {cookie_name}",
                    description=(
                        f"The cookie '{cookie_name}' was issued without the 'HttpOnly' flag. "
                        "Client-side scripts (e.g., via Cross-Site Scripting flaws) can access this cookie "
                        "via document.cookie, enabling credential/session theft."
                    ),
                    owasp_category=OWASPCategory.A07_IDENTIFICATION_AUTH_FAILURES,
                    cvss_metrics={
                        "AV": "N", "AC": "L", "PR": "N", "UI": "R",
                        "S": "U", "C": "H", "I": "N", "A": "N"
                    },
                    affected_endpoint=str(response.url),
                    evidence=evidence_obj,
                    remediation_advice=(
                        f"Append '; HttpOnly' to the Set-Cookie directive for '{cookie_name}' unless "
                        "client-side JavaScript explicitly requires read access to it."
                    ),
                    remediation_code_snippet=f"Set-Cookie: {cookie_name}=[value]; Path=/; Secure; HttpOnly; SameSite=Lax",
                    verification_probe_info={
                        "type": "cookie_check",
                        "cookie_name": cookie_name,
                        "flag": "httponly"
                    }
                )
                f.finalize_cvss()
                findings.append(f)

            # Flag Missing Secure
            if not has_secure:
                f = CandidateFinding(
                    title=f"Cookie Lacks 'Secure' Flag: {cookie_name}",
                    description=(
                        f"The cookie '{cookie_name}' was issued without the 'Secure' directive. "
                        "Browsers will transmit this cookie over unencrypted HTTP channels if an insecure link or asset is requested, "
                        "exposing it to network interception (MitM)."
                    ),
                    owasp_category=OWASPCategory.A02_CRYPTOGRAPHIC_FAILURES,
                    cvss_metrics={
                        "AV": "N", "AC": "H", "PR": "N", "UI": "N",
                        "S": "U", "C": "H", "I": "N", "A": "N"
                    },
                    affected_endpoint=str(response.url),
                    evidence=evidence_obj,
                    remediation_advice=f"Ensure the 'Secure' attribute is attached to cookie '{cookie_name}'.",
                    remediation_code_snippet=f"Set-Cookie: {cookie_name}=[value]; Secure; HttpOnly; SameSite=Lax",
                    verification_probe_info={
                        "type": "cookie_check",
                        "cookie_name": cookie_name,
                        "flag": "secure"
                    }
                )
                f.finalize_cvss()
                findings.append(f)

            # Flag Missing or Insecure SameSite
            if not samesite_flag or "samesite=none" in samesite_flag:
                f = CandidateFinding(
                    title=f"Cookie Has Insecure or Missing 'SameSite' Flag: {cookie_name}",
                    description=(
                        f"The cookie '{cookie_name}' does not specify a protective 'SameSite=Lax' or 'SameSite=Strict' attribute. "
                        "This increases susceptibility to Cross-Site Request Forgery (CSRF) and cross-site data leakage."
                    ),
                    owasp_category=OWASPCategory.A01_BROKEN_ACCESS_CONTROL,
                    cvss_metrics={
                        "AV": "N", "AC": "L", "PR": "N", "UI": "R",
                        "S": "U", "C": "N", "I": "M" if "I" in {} else "L", "A": "N"
                    },
                    affected_endpoint=str(response.url),
                    evidence=evidence_obj,
                    remediation_advice=f"Set 'SameSite=Lax' (recommended) or 'SameSite=Strict' on cookie '{cookie_name}'.",
                    remediation_code_snippet=f"Set-Cookie: {cookie_name}=[value]; Path=/; Secure; HttpOnly; SameSite=Lax",
                    verification_probe_info={
                        "type": "cookie_check",
                        "cookie_name": cookie_name,
                        "flag": "samesite"
                    }
                )
                f.finalize_cvss()
                findings.append(f)

        return findings

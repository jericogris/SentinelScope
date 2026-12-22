"""
CORS Configuration Analyzer
Detects dangerous Cross-Origin Resource Sharing misconfigurations:
1. Arbitrary origin reflection with credentials
2. Overly permissive wildcard origin with credentials
3. 'null' origin allowance with credentials
"""
from typing import List, Dict, Any
import httpx

from shared.enums import OWASPCategory, FindingStatus, RemediationStatus
from assessment_engine.core.base_analyzer import BaseAnalyzer, CandidateFinding
from assessment_engine.core.evidence import EvidenceCollector
from assessment_engine.core.scope_guard import ScopeGuard


class CORSAnalyzer(BaseAnalyzer):
    name = "CORSAnalyzer"
    description = "Evaluates CORS policies for origin reflection and credentials exposure"
    category = OWASPCategory.A01_BROKEN_ACCESS_CONTROL

    async def analyze(
        self,
        target_url: str,
        client: httpx.AsyncClient,
        scope_guard: ScopeGuard,
        context: Dict[str, Any]
    ) -> List[CandidateFinding]:
        findings: List[CandidateFinding] = []

        test_origin = "https://untrusted-sentinel-audit.internal"
        req_headers = {
            "Origin": test_origin,
            "Access-Control-Request-Method": "GET"
        }

        try:
            # 1. Test standard GET with Origin
            resp = await client.get(target_url, headers=req_headers, timeout=6.0)
            acao = resp.headers.get("access-control-allow-origin", "").strip()
            acac = resp.headers.get("access-control-allow-credentials", "").lower().strip()

            evidence_obj = EvidenceCollector.capture(
                endpoint=target_url,
                method="GET",
                request_headers=req_headers,
                response_status=resp.status_code,
                response_headers=dict(resp.headers),
                response_body=resp.text[:400] if resp.text else None
            )

            # Check arbitrary origin reflection with credentials
            if acao == test_origin and acac == "true":
                f = CandidateFinding(
                    title="Insecure CORS Policy: Arbitrary Origin Reflection with Credentials",
                    description=(
                        f"The server insecurely echoes back the untrusted Origin '{test_origin}' in "
                        "Access-Control-Allow-Origin while also setting Access-Control-Allow-Credentials: true. "
                        "This permits any attacker website visited by an authenticated user to perform cross-origin "
                        "authenticated API requests and exfiltrate sensitive user data."
                    ),
                    owasp_category=OWASPCategory.A01_BROKEN_ACCESS_CONTROL,
                    cvss_metrics={
                        "AV": "N", "AC": "L", "PR": "N", "UI": "R",
                        "S": "U", "C": "H", "I": "H", "A": "N"
                    },
                    affected_endpoint=target_url,
                    evidence=evidence_obj,
                    remediation_advice=(
                        "Avoid dynamically reflecting the request Origin header. Instead, maintain an explicit "
                        "whitelist of trusted origins and only return Access-Control-Allow-Origin if the origin matches "
                        "that strict whitelist."
                    ),
                    remediation_code_snippet=(
                        "# FastAPI CORS Middleware Best Practice\n"
                        "from fastapi.middleware.cors import CORSMiddleware\n\n"
                        "app.add_middleware(\n"
                        "    CORSMiddleware,\n"
                        "    allow_origins=['https://app.yourcompany.com'], # Explicit whitelist\n"
                        "    allow_credentials=True,\n"
                        "    allow_methods=['GET', 'POST', 'PUT', 'DELETE'],\n"
                        "    allow_headers=['*'],\n"
                        ")"
                    ),
                    verification_probe_info={
                        "type": "cors_probe",
                        "test_origin": test_origin,
                        "requires_reflection": True
                    }
                )
                f.finalize_cvss()
                findings.append(f)

            # Check wildcard with credentials
            elif acao == "*" and acac == "true":
                f = CandidateFinding(
                    title="Invalid CORS Configuration: Wildcard Origin with Credentials",
                    description=(
                        "The server specifies Access-Control-Allow-Origin: * along with Access-Control-Allow-Credentials: true. "
                        "While standard browsers block this combination according to the Fetch specification, "
                        "it demonstrates a critical misconfiguration in origin validation logic."
                    ),
                    owasp_category=OWASPCategory.A05_SECURITY_MISCONFIGURATION,
                    cvss_metrics={
                        "AV": "N", "AC": "L", "PR": "N", "UI": "N",
                        "S": "U", "C": "L", "I": "N", "A": "N"
                    },
                    affected_endpoint=target_url,
                    evidence=evidence_obj,
                    remediation_advice="Do not combine wildcard origin '*' with credentials enabled.",
                    remediation_code_snippet="Access-Control-Allow-Origin: https://trusted.example.com",
                    verification_probe_info={"type": "cors_probe", "test_origin": "*"}
                )
                f.finalize_cvss()
                findings.append(f)

            # Check null origin
            null_resp = await client.get(target_url, headers={"Origin": "null"}, timeout=6.0)
            if null_resp.headers.get("access-control-allow-origin", "").strip() == "null" and null_resp.headers.get("access-control-allow-credentials", "").lower().strip() == "true":
                evidence_null = EvidenceCollector.capture(
                    endpoint=target_url,
                    method="GET",
                    request_headers={"Origin": "null"},
                    response_status=null_resp.status_code,
                    response_headers=dict(null_resp.headers)
                )
                f = CandidateFinding(
                    title="Insecure CORS Policy: 'null' Origin Allowed with Credentials",
                    description=(
                        "The server allows the 'null' origin with credentials. Sandboxed iframes, local file schemes, "
                        "and data URIs send Origin: null. An attacker can exploit this via sandboxed iframe attacks."
                    ),
                    owasp_category=OWASPCategory.A01_BROKEN_ACCESS_CONTROL,
                    cvss_metrics={
                        "AV": "N", "AC": "H", "PR": "N", "UI": "R",
                        "S": "U", "C": "H", "I": "L", "A": "N"
                    },
                    affected_endpoint=target_url,
                    evidence=evidence_null,
                    remediation_advice="Never whitelist or permit the 'null' origin in CORS configuration.",
                    verification_probe_info={"type": "cors_probe", "test_origin": "null"}
                )
                f.finalize_cvss()
                findings.append(f)

        except Exception:
            pass

        return findings

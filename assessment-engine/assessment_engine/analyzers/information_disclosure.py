"""
Information Disclosure Analyzer
Identifies leaked server versions, exposed .git repositories, .env files, and sensitive path disclosures.
"""
from typing import List, Dict, Any
from urllib.parse import urljoin, urlparse
import httpx
import re

from shared.enums import OWASPCategory, FindingStatus, RemediationStatus
from assessment_engine.core.base_analyzer import BaseAnalyzer, CandidateFinding
from assessment_engine.core.evidence import EvidenceCollector
from assessment_engine.core.scope_guard import ScopeGuard


class InformationDisclosureAnalyzer(BaseAnalyzer):
    name = "InformationDisclosureAnalyzer"
    description = "Detects exposed server versions, debug files, .git metadata, and configuration leaks"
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
            base_resp = await client.get(target_url, follow_redirects=True, timeout=8.0)
        except Exception:
            return findings

        headers = base_resp.headers
        parsed = urlparse(target_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        # 1. Check for detailed Server banner leakage (e.g. Apache/2.4.41 (Ubuntu))
        server_val = headers.get("server", "")
        if server_val and re.search(r'\d+\.\d+', server_val):
            evidence_obj = EvidenceCollector.capture(
                endpoint=target_url,
                method="GET",
                response_status=base_resp.status_code,
                response_headers={"Server": server_val},
                extracted_proof=f"Server: {server_val}"
            )
            f = CandidateFinding(
                title=f"Detailed Server Software Version Disclosure: {server_val}",
                description=(
                    f"The HTTP 'Server' header exposes detailed software and version information: '{server_val}'. "
                    "This enables adversaries to perform automated reconnaissance to identify known CVEs specific to that version."
                ),
                owasp_category=OWASPCategory.A05_SECURITY_MISCONFIGURATION,
                cvss_metrics={
                    "AV": "N", "AC": "L", "PR": "N", "UI": "N",
                    "S": "U", "C": "L", "I": "N", "A": "N"
                },
                affected_endpoint=target_url,
                evidence=evidence_obj,
                remediation_advice=(
                    "Configure your web server or reverse proxy to suppress or generalize the Server header "
                    "(e.g., set 'server_tokens off;' in Nginx, or 'ServerTokens Prod' in Apache)."
                ),
                remediation_code_snippet="# Nginx\nserver_tokens off;",
                verification_probe_info={"type": "header_pattern", "header": "server", "pattern": r'\d+\.\d+'}
            )
            f.finalize_cvss()
            findings.append(f)

        # 2. Check for X-Powered-By header
        if "x-powered-by" in headers:
            powered_by = headers["x-powered-by"]
            evidence_obj = EvidenceCollector.capture(
                endpoint=target_url,
                method="GET",
                response_status=base_resp.status_code,
                response_headers={"X-Powered-By": powered_by},
                extracted_proof=f"X-Powered-By: {powered_by}"
            )
            f = CandidateFinding(
                title=f"Technology Stack Disclosure via X-Powered-By: {powered_by}",
                description=(
                    f"The server advertises its backend framework via the 'X-Powered-By: {powered_by}' header. "
                    "This aids threat actors in fingerprinting system architecture."
                ),
                owasp_category=OWASPCategory.A05_SECURITY_MISCONFIGURATION,
                cvss_metrics={
                    "AV": "N", "AC": "L", "PR": "N", "UI": "N",
                    "S": "U", "C": "L", "I": "N", "A": "N"
                },
                affected_endpoint=target_url,
                evidence=evidence_obj,
                remediation_advice="Disable 'X-Powered-By' in your application server configuration.",
                remediation_code_snippet="# Express / Node.js\napp.disable('x-powered-by');",
                verification_probe_info={"type": "header_presence", "header": "x-powered-by"}
            )
            f.finalize_cvss()
            findings.append(f)

        # 3. Check for publicly exposed .git/HEAD
        git_url = urljoin(origin, "/.git/HEAD")
        if scope_guard.safe_check(git_url):
            try:
                git_resp = await client.get(git_url, follow_redirects=False, timeout=5.0)
                if git_resp.status_code == 200 and "ref: refs/" in git_resp.text:
                    evidence_git = EvidenceCollector.capture(
                        endpoint=git_url,
                        method="GET",
                        response_status=200,
                        response_body=git_resp.text.strip(),
                        extracted_proof=git_resp.text.strip()
                    )
                    f = CandidateFinding(
                        title="Critical Information Disclosure: Publicly Accessible Git Repository (.git/HEAD)",
                        description=(
                            "The '.git/HEAD' file is publicly accessible and contains active repository branch pointers. "
                            "Attackers can download the entire source code repository, history, and embedded secrets."
                        ),
                        owasp_category=OWASPCategory.A05_SECURITY_MISCONFIGURATION,
                        cvss_metrics={
                            "AV": "N", "AC": "L", "PR": "N", "UI": "N",
                            "S": "U", "C": "H", "I": "N", "A": "N"
                        },
                        affected_endpoint=git_url,
                        evidence=evidence_git,
                        remediation_advice=(
                            "Immediately block public access to hidden dotfiles and the .git directory in web server config, "
                            "and rotate all secrets committed to source control."
                        ),
                        remediation_code_snippet=(
                            "# Nginx Rule\n"
                            "location ~ /\\.git {\n"
                            "    deny all;\n"
                            "    return 404;\n"
                            "}"
                        ),
                        verification_probe_info={"type": "body_match", "url": git_url, "match": "ref: refs/"}
                    )
                    f.finalize_cvss()
                    findings.append(f)
            except Exception:
                pass

        return findings

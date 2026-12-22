"""
Client Configuration Exposure Security Rules
Audits HTML responses and client-side scripts for leaked API keys, private keys,
debugging flags, and internal staging endpoints.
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


class ClientSideConfigExposureRule(SecurityRule):
    """
    Audits HTML pages and client-side scripts for accidental leakage of:
    - Secret API keys (AWS, Stripe, Google)
    - Embedded Private Cryptographic Keys
    - Enabled client-side debug flags (debug: true, window.__DEBUG__)
    - Hardcoded internal staging / dev endpoints
    """
    rule_id = "RULE-SEC-007"
    name = "Unsafe Client-Side Configuration Exposure"
    description = (
        "Audits client-side HTML, JavaScript bundles, and configuration objects to identify "
        "exposed credentials, private keys, debug toggles, or internal backend addresses."
    )
    category = "Security Misconfiguration"
    owasp_category = OWASPCategory.A05_SECURITY_MISCONFIGURATION
    severity = SeverityLevel.HIGH
    confidence = FindingConfidence.HIGH
    prerequisites = []
    remediation = (
        "Never embed private API keys, secrets, or debug flags into frontend client-side bundles. "
        "Use server-side environment variables and proxy external API calls through authenticated backend routes."
    )
    evidence_requirements = ["exposed_token_type", "sanitized_match", "endpoint_url"]

    LEAK_PATTERNS = [
        ("AWS Access Key ID", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), SeverityLevel.HIGH),
        ("Stripe Live Secret Key", re.compile(r"\b(sk_live_[0-9a-zA-Z]{24,})\b"), SeverityLevel.CRITICAL),
        ("Private Cryptographic Key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), SeverityLevel.CRITICAL),
        ("Google API Key", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"), SeverityLevel.MEDIUM),
        ("Client-Side Debug Mode", re.compile(r"(?:window\.__DEBUG__|debug_mode|DEBUG_ENABLED)\s*=\s*true", re.IGNORECASE), SeverityLevel.LOW),
        ("Hardcoded Localhost Endpoint", re.compile(r"https?://(?:localhost|127\.0\.0\.1):\d{2,5}"), SeverityLevel.LOW),
    ]

    def check(self, context: AssessmentContext) -> RuleEvaluationResult:
        # Collect content from all cached responses and base response
        texts_to_audit = []
        for url, resp in context.http_responses.items():
            body = resp.get("body")
            if body and isinstance(body, str):
                texts_to_audit.append((url, body))

        base_resp = context.get_base_response()
        if base_resp and base_resp.get("body") and (context.target_url, base_resp["body"]) not in texts_to_audit:
            texts_to_audit.append((context.target_url, base_resp["body"]))

        if not texts_to_audit:
            return self._create_result(
                status=RuleStatus.NOT_APPLICABLE,
                message="No client-side HTML or script bodies available to inspect.",
            )

        leaks_found = []
        target_url = context.target_url or "target"

        for url, text in texts_to_audit:
            for pattern_name, regex, sev in self.LEAK_PATTERNS:
                matches = regex.findall(text)
                if matches:
                    sample = matches[0] if isinstance(matches[0], str) else str(matches[0])
                    # Mask sensitive portion
                    masked_sample = (sample[:6] + "..." + sample[-4:]) if len(sample) > 12 else sample
                    leaks_found.append({
                        "url": url,
                        "type": pattern_name,
                        "sample": masked_sample,
                        "severity": sev,
                    })

        if not leaks_found:
            return self._create_result(
                status=RuleStatus.PASS,
                message="No unsafe credentials, private keys, or debug configuration exposures detected in client assets.",
                evidence={"audited_assets_count": len(texts_to_audit)}
            )

        findings = []
        for leak in leaks_found:
            finding = self.create_candidate_finding(
                title=f"Unsafe Client-Side Exposure: {leak['type']}",
                description=f"Detected potentially sensitive client-side configuration ({leak['type']}) in asset at {leak['url']}: {leak['sample']}.",
                affected_endpoint=leak["url"],
                evidence=HttpEvidence(
                    endpoint=leak["url"],
                    method="GET",
                    response_status=200,
                    response_headers={},
                    extracted_token_or_proof=f"Exposed {leak['type']}: {leak['sample']}"
                ),
                remediation_advice="Remove sensitive credentials from client bundles and store them securely in backend environment variables."
            )
            finding.severity = leak["severity"]
            findings.append(finding)

        return self._create_result(
            status=RuleStatus.FAIL,
            message=f"Detected {len(leaks_found)} sensitive client-side configuration exposure(s).",
            findings=findings,
            evidence={
                "leaks": leaks_found,
                "endpoint": target_url
            }
        )

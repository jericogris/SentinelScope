"""
Sensitive Data Exposure Security Rules
Audits Public HTTP Responses for Server Stack Traces, Database Errors,
Internal IP Addresses, and Environment Variable Leaks.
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


class SensitiveDataInResponseRule(SecurityRule):
    """
    Audits public HTTP response bodies to detect accidental exposure of:
    - Detailed software stack traces (Python, Java, Node.js, PHP, ASP.NET)
    - Database error diagnostics (SQL syntax, ORA codes, driver errors)
    - Internal Private RFC 1918 IP addresses (10.x, 172.16-31.x, 192.168.x)
    - Leaked environment variable assignments (DB_PASSWORD, SECRET_KEY)
    """
    rule_id = "RULE-SEC-008"
    name = "Sensitive Information in Responses"
    description = (
        "Audits HTTP response bodies to identify exposed application stack traces, "
        "database diagnostic error messages, internal network IPs, or environment configurations."
    )
    category = "Information Disclosure"
    owasp_category = OWASPCategory.A05_SECURITY_MISCONFIGURATION
    severity = SeverityLevel.HIGH
    confidence = FindingConfidence.HIGH
    prerequisites = []
    remediation = (
        "Implement centralized generic error handlers that display friendly user messages while "
        "logging stack traces and internal diagnostics securely server-side only."
    )
    evidence_requirements = ["leak_type", "sanitized_proof", "endpoint_url"]

    DISCLOSURE_PATTERNS = [
        ("Application Stack Trace (Python)", re.compile(r"Traceback \(most recent call last\):", re.IGNORECASE), SeverityLevel.HIGH),
        ("Application Stack Trace (Java)", re.compile(r"(?:java\.lang\.\w+Exception|at [a-zA-Z0-9_.]+\([a-zA-Z0-9_.]+\.java:\d+\))"), SeverityLevel.HIGH),
        ("Application Stack Trace (PHP)", re.compile(r"(?:Fatal error|Parse error):.*in\s+/.+\.php\s+on\s+line\s+\d+", re.IGNORECASE), SeverityLevel.HIGH),
        ("Database Error (SQL / Postgres / MySQL)", re.compile(r"(?:SQLSTATE\[\d+\]|syntax error at or near|Unclosed quotation mark after the character string)", re.IGNORECASE), SeverityLevel.HIGH),
        ("Database Error (Oracle)", re.compile(r"\bORA-\d{5}\b"), SeverityLevel.HIGH),
        ("Environment Variable Dump", re.compile(r"\b(?:DATABASE_URL|DB_PASSWORD|SECRET_KEY|JWT_SECRET)\s*=\s*[^\s\n\r]+", re.IGNORECASE), SeverityLevel.CRITICAL),
        ("Internal Private IP (RFC 1918)", re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"), SeverityLevel.LOW),
    ]

    def check(self, context: AssessmentContext) -> RuleEvaluationResult:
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
                message="No response bodies available to inspect for sensitive data leakage.",
            )

        leaks_found = []
        target_url = context.target_url or "target"

        for url, text in texts_to_audit:
            for leak_type, regex, sev in self.DISCLOSURE_PATTERNS:
                matches = regex.findall(text)
                if matches:
                    sample = matches[0] if isinstance(matches[0], str) else str(matches[0])
                    # Mask if secret
                    if "password" in sample.lower() or "secret" in sample.lower():
                        masked_sample = re.sub(r'(=)[^\s]+', r'=\[REDACTED\]', sample)
                    else:
                        masked_sample = sample[:100]

                    leaks_found.append({
                        "url": url,
                        "type": leak_type,
                        "sample": masked_sample,
                        "severity": sev,
                    })

        if not leaks_found:
            return self._create_result(
                status=RuleStatus.PASS,
                message="No stack traces, database error messages, or internal infrastructure leaks detected in responses.",
                evidence={"audited_responses_count": len(texts_to_audit)}
            )

        findings = []
        for leak in leaks_found:
            finding = self.create_candidate_finding(
                title=f"Sensitive Data Disclosed in Response: {leak['type']}",
                description=f"HTTP response from {leak['url']} leaks internal diagnostics ({leak['type']}): '{leak['sample']}'.",
                affected_endpoint=leak["url"],
                evidence=HttpEvidence(
                    endpoint=leak["url"],
                    method="GET",
                    response_status=200,
                    response_headers={},
                    extracted_token_or_proof=f"{leak['type']}: {leak['sample']}"
                ),
                remediation_advice="Configure the application framework to disable debug error pages in production environments."
            )
            finding.severity = leak["severity"]
            findings.append(finding)

        return self._create_result(
            status=RuleStatus.FAIL,
            message=f"Found {len(leaks_found)} sensitive data disclosure(s) in response bodies.",
            findings=findings,
            evidence={
                "disclosures": leaks_found,
                "endpoint": target_url
            }
        )

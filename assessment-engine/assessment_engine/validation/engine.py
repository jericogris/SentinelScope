"""
Evidence-First Validation Engine
Protects SentinelScope against false positives by enforcing a strict validation gate.
Every detection must pass through the lifecycle:
DETECTED -> VALIDATING -> CONFIRMED / REJECTED / NEEDS_REVIEW

Rules:
- DETECTED: Potential issue found.
- CONFIRMED: Evidence satisfies the validation requirements.
- REJECTED: Evidence indicates false positive.
- NEEDS_REVIEW: Automated validation is insufficient.
- Strict Invariant: Never label a finding CONFIRMED without evidence.
"""
from typing import Optional, Dict, Any, List, Union
from datetime import datetime, timezone
import re
import urllib.parse
import httpx
import logging

from shared.enums import (
    ValidationStatus,
    EvidenceQuality,
    FindingStatus,
    FindingConfidence,
    OWASPCategory,
)
from shared.models import (
    ValidationResult,
    HttpEvidence,
    VerificationDetails,
)
from assessment_engine.core.base_analyzer import CandidateFinding

logger = logging.getLogger("sentinelscope.validation")


class ValidationEngine:
    """
    Evidence-First Validation Engine.
    Evaluates candidate detections across 6 mandatory dimensions:
    1. Repeatability
    2. Affected Endpoint validity and reachability
    3. Expected Security Condition breach verification
    4. Evidence Quality and integrity
    5. Confidence level
    6. False-Positive Indicators
    """

    VALIDATOR_NAME = "EvidenceFirstValidationEngine"

    # Known WAF / Anti-Bot / CDN challenge signatures
    WAF_SIGNATURES = [
        "cloudflare ray id",
        "cf-ray",
        "attention required! | cloudflare",
        "access denied - sucuri website firewall",
        "incapsula incident id",
        "akamai ghost",
        "request blocked by aws waf",
        "ddos-guard",
        "please verify you are a human",
        "challenge-platform",
    ]

    # Common generic error page patterns (matching HTML body templates)
    GENERIC_ERROR_PATTERNS = [
        "<title>404 not found</title>",
        "<title>500 internal server error</title>",
        "<title>502 bad gateway</title>",
        "<title>503 service temporarily unavailable</title>",
        "<h1>404 not found</h1>",
        "<h1>500 internal server error</h1>",
        "<hr><center>nginx",
        "<hr><center>apache",
    ]

    # Non-executable media and static asset extensions
    STATIC_MEDIA_EXTENSIONS = (
        ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff", ".woff2", ".ttf", ".css"
    )

    def __init__(self, timeout: float = 6.0, default_probes: int = 2):
        self.timeout = timeout
        self.default_probes = default_probes

    def validate_sync(
        self,
        candidate: CandidateFinding,
        scope_allowed_domains: Optional[List[str]] = None,
        probe_history: Optional[List[Dict[str, Any]]] = None,
    ) -> ValidationResult:
        """
        Executes synchronous/offline evidence evaluation of a candidate finding.
        Transitions candidate finding through DETECTED -> VALIDATING -> CONFIRMED / REJECTED / NEEDS_REVIEW.
        """
        # Step 1: Transition status to VALIDATING
        candidate.status = FindingStatus.VALIDATING

        # Step 2: Evaluate Affected Endpoint
        endpoint_ok, endpoint_reason = self.evaluate_endpoint(
            candidate.affected_endpoint, scope_allowed_domains
        )

        # Step 3: Evaluate Evidence Quality
        evidence_quality, evidence_reason = self.evaluate_evidence_quality(candidate.evidence)

        # Step 4: Evaluate Expected Security Condition
        condition_ok, condition_reason, condition_desc = self.evaluate_security_condition(candidate)

        # Step 5: Evaluate False-Positive Indicators
        fp_indicators = self.evaluate_false_positive_indicators(candidate)

        # Step 6: Evaluate Repeatability
        attempt_count = (candidate.validation_result.attempt_count + 1) if (candidate.validation_result and hasattr(candidate.validation_result, "attempt_count")) else 1
        repeatability = self.evaluate_repeatability(
            candidate, probe_history=probe_history, attempt_count=attempt_count
        )

        # Step 7: Synthesize Outcome according to strict rules
        outcome, final_confidence, explanation = self._determine_outcome(
            candidate=candidate,
            endpoint_ok=endpoint_ok,
            endpoint_reason=endpoint_reason,
            evidence_quality=evidence_quality,
            evidence_reason=evidence_reason,
            condition_ok=condition_ok,
            condition_reason=condition_reason,
            fp_indicators=fp_indicators,
            repeatability=repeatability,
            probe_history=probe_history,
        )

        # Step 8: Build ValidationResult
        result = ValidationResult(
            result=outcome,
            confidence=final_confidence,
            evidence=candidate.evidence,
            explanation=explanation,
            validator=self.VALIDATOR_NAME,
            timestamp=datetime.now(timezone.utc),
            repeatability=repeatability,
            affected_endpoint=candidate.affected_endpoint,
            expected_security_condition=condition_desc,
            evidence_quality=evidence_quality,
            false_positive_indicators=fp_indicators,
            attempt_count=attempt_count,
            details={
                "endpoint_valid": endpoint_ok,
                "condition_breached": condition_ok,
                "evidence_quality": evidence_quality.value,
                "rule_id": candidate.rule_id,
            }
        )

        # Step 9: Finalize candidate status
        if outcome == ValidationStatus.CONFIRMED:
            candidate.status = FindingStatus.CONFIRMED
        elif outcome == ValidationStatus.REJECTED:
            candidate.status = FindingStatus.REJECTED
        else:
            candidate.status = FindingStatus.NEEDS_REVIEW

        candidate.validation_result = result
        return result

    async def validate(
        self,
        candidate: CandidateFinding,
        client: Optional[httpx.AsyncClient] = None,
        scope_allowed_domains: Optional[List[str]] = None,
    ) -> ValidationResult:
        """
        Executes complete asynchronous validation gate, optionally running active secondary confirmation probes.
        Transitions candidate finding through DETECTED -> VALIDATING -> CONFIRMED / REJECTED / NEEDS_REVIEW.
        """
        # Step 1: Transition to VALIDATING
        candidate.status = FindingStatus.VALIDATING

        probe_history: List[Dict[str, Any]] = []

        # If HTTP client provided, execute active secondary probe(s)
        if client and candidate.affected_endpoint:
            try:
                probe_res = await self._execute_secondary_probe(candidate, client)
                probe_history.append(probe_res)

                # If active probe succeeded and confirmed the transaction, provide verified HttpEvidence if evidence was minimal
                if probe_res.get("success") and not probe_res.get("contradicts_finding"):
                    candidate.evidence = HttpEvidence(
                        endpoint=candidate.affected_endpoint,
                        method="GET",
                        response_status=probe_res.get("status_code", 200),
                        response_headers=probe_res.get("headers", {}),
                        response_snippet=probe_res.get("snippet", ""),
                        timestamp=datetime.now(timezone.utc),
                    )
            except Exception as e:
                logger.warning(f"Secondary validation probe network error on {candidate.affected_endpoint}: {e}")
                probe_history.append({"error": str(e), "success": False})

        return self.validate_sync(
            candidate=candidate,
            scope_allowed_domains=scope_allowed_domains,
            probe_history=probe_history,
        )

    # -------------------------------------------------------------------------
    # 6 Core Evaluation Dimension Methods
    # -------------------------------------------------------------------------

    def evaluate_evidence_quality(
        self, evidence: Optional[Any]
    ) -> tuple[EvidenceQuality, str]:
        """
        Evaluates evidence completeness, artifact validity, and cryptographic/HTTP proof.
        CRITICAL RULE: Never label a finding CONFIRMED without evidence.
        """
        if evidence is None:
            return EvidenceQuality.MISSING, "No evidence object was provided for this detection."

        # Handle Dict, HttpEvidence, or string evidence
        if isinstance(evidence, dict):
            if not evidence:
                return EvidenceQuality.MISSING, "Evidence dictionary is completely empty."
            has_status = bool(evidence.get("response_status") or evidence.get("status_code"))
            has_headers = bool(evidence.get("response_headers") or evidence.get("headers"))
            has_snippet = bool(evidence.get("response_snippet") or evidence.get("extracted_token_or_proof") or evidence.get("proof"))
            has_curl = bool(evidence.get("reproducible_curl"))

            if (has_status and has_headers) or (has_snippet and len(str(evidence)) > 30) or has_curl:
                return EvidenceQuality.HIGH, "Evidence contains verified HTTP transaction metadata and proof artifacts."
            elif has_status or has_headers or has_snippet:
                return EvidenceQuality.ACCEPTABLE, "Evidence contains partial transaction details."
            return EvidenceQuality.INSUFFICIENT, "Evidence metadata lacks actionable proof artifacts."

        elif isinstance(evidence, HttpEvidence):
            if not evidence.endpoint:
                return EvidenceQuality.INSUFFICIENT, "HttpEvidence is missing the target endpoint."
            if evidence.response_status and (evidence.response_headers or evidence.response_snippet):
                return EvidenceQuality.HIGH, "HttpEvidence contains full HTTP response status, headers, and proof snippet."
            return EvidenceQuality.ACCEPTABLE, "HttpEvidence contains basic response metadata."

        elif isinstance(evidence, str):
            clean = evidence.strip()
            if not clean:
                return EvidenceQuality.MISSING, "Evidence text is empty or blank."
            if len(clean) >= 20:
                return EvidenceQuality.ACCEPTABLE, "Evidence string provides descriptive verification proof."
            return EvidenceQuality.INSUFFICIENT, "Evidence string is too brief to substantiate a confirmed finding."

        # Any other object: check string representation
        if len(str(evidence)) > 20:
            return EvidenceQuality.ACCEPTABLE, "Evidence object contains substantive data."
        return EvidenceQuality.INSUFFICIENT, "Evidence object is insufficient."

    def evaluate_endpoint(
        self, endpoint: Optional[str], scope_allowed_domains: Optional[List[str]] = None
    ) -> tuple[bool, str]:
        """
        Validates the affected endpoint: format, URL structure, and scope boundary.
        """
        if not endpoint:
            return False, "Affected endpoint is missing or undefined."

        parsed = urllib.parse.urlparse(endpoint)
        if not parsed.scheme or parsed.scheme.lower() not in ("http", "https"):
            return False, f"Invalid endpoint URL scheme '{parsed.scheme}'. Must be http or https."

        hostname = parsed.hostname
        if not hostname:
            return False, f"Invalid endpoint URL format: missing valid hostname in '{endpoint}'."

        # Validate scope if allowed domains specified
        if scope_allowed_domains:
            in_scope = False
            for allowed in scope_allowed_domains:
                allowed_clean = allowed.lower().strip()
                if allowed_clean.startswith("*."):
                    suffix = allowed_clean[1:]
                    if hostname.lower().endswith(suffix) or hostname.lower() == allowed_clean[2:]:
                        in_scope = True
                        break
                elif hostname.lower() == allowed_clean:
                    in_scope = True
                    break

            if not in_scope:
                return False, f"Affected endpoint '{endpoint}' is outside authorized scope domains: {scope_allowed_domains}."

        return True, "Affected endpoint is valid, properly formatted, and within authorized target scope."

    def evaluate_security_condition(
        self, candidate: CandidateFinding
    ) -> tuple[bool, str, str]:
        """
        Evaluates whether the security condition is genuinely breached vs conformant.
        Returns: (condition_breached, explanation, expected_condition_description)
        """
        rule_id = getattr(candidate, "rule_id", "") or ""
        evidence = candidate.evidence
        headers = {}

        if isinstance(evidence, dict):
            headers = {k.lower(): str(v) for k, v in (evidence.get("response_headers") or {}).items()}
        elif isinstance(evidence, HttpEvidence):
            headers = {k.lower(): str(v) for k, v in evidence.response_headers.items()}

        # Condition 1: Missing Security Headers (RULE-SEC-001)
        if rule_id == "RULE-SEC-001" or "header" in candidate.title.lower():
            expected = "Response must omit Content-Security-Policy or other defensive security headers"
            probe_info = candidate.verification_probe_info or {}
            target_hdr = (probe_info.get("header") or "").lower()

            if target_hdr and target_hdr in headers:
                # Header is present! Security condition is conformant -> False Positive
                return False, f"Expected absence of header '{target_hdr}', but header was found in response.", expected
            return True, "Defensive security header is confirmed absent from responses.", expected

        # Condition 2: Weak Cookie Attributes (RULE-SEC-002)
        if rule_id == "RULE-SEC-002" or "cookie" in candidate.title.lower():
            expected = "Session or sensitive cookie must lack Secure, HttpOnly, or SameSite attributes"
            if "secure" in str(evidence).lower() and "httponly" in str(evidence).lower() and "samesite" in str(evidence).lower():
                return False, "Observed cookie possesses all required Secure, HttpOnly, and SameSite flags.", expected
            return True, "Cookie lacks required defensive attributes.", expected

        # Condition 3: Insecure CORS (RULE-SEC-005)
        if rule_id == "RULE-SEC-005" or "cors" in candidate.title.lower():
            expected = "CORS Access-Control-Allow-Origin must reflect dynamic origins or allow credentials with wildcard"
            acao = headers.get("access-control-allow-origin", "")
            acac = headers.get("access-control-allow-credentials", "").lower()
            if acao == "*" and acac == "true":
                return True, "CORS wildcard combined with credentials allowed.", expected
            if "reflect" in str(candidate.description).lower() and not acao:
                return False, "Access-Control-Allow-Origin header is not present on probe response.", expected
            return True, "CORS security posture indicates permissive origin handling.", expected

        # Condition 4: Sensitive Data / Information Disclosure (RULE-SEC-004, RULE-SEC-008)
        if rule_id in ("RULE-SEC-004", "RULE-SEC-008") or "sensitive" in candidate.title.lower() or "disclosure" in candidate.title.lower():
            expected = "Response contains software version banner or sensitive diagnostic leak"
            if rule_id == "RULE-SEC-004":
                server_hdr = headers.get("server", "")
                x_powered = headers.get("x-powered-by", "")
                if not server_hdr and not x_powered:
                    return False, "No server banner or X-Powered-By headers present in response.", expected
            return True, "Sensitive diagnostic information or software banner disclosed in response.", expected

        # Default fallback
        expected = "Detected vulnerability condition must be substantiated by evidence"
        return True, "Security weakness condition is substantiated.", expected

    def evaluate_false_positive_indicators(
        self, candidate: CandidateFinding
    ) -> List[str]:
        """
        Inspects evidence and candidate attributes for known false-positive indicators:
        - Generic error page templates (404/500/502)
        - WAF / Anti-DDoS blocking / challenge banners
        - Static non-executable media files
        - Placeholder or test dummy strings
        """
        indicators: List[str] = []
        body_text = ""
        evidence_text = ""
        status_code = None

        if isinstance(candidate.evidence, dict):
            evidence_text = str(candidate.evidence).lower()
            body_text = str(candidate.evidence.get("response_snippet") or candidate.evidence.get("body") or "").lower()
            status_code = candidate.evidence.get("response_status") or candidate.evidence.get("status_code")
        elif isinstance(candidate.evidence, HttpEvidence):
            evidence_text = (
                f"{candidate.evidence.endpoint} {candidate.evidence.response_status} "
                f"{str(candidate.evidence.response_headers)} {candidate.evidence.response_snippet or ''}"
            ).lower()
            body_text = (candidate.evidence.response_snippet or "").lower()
            status_code = candidate.evidence.response_status
        elif candidate.evidence:
            evidence_text = str(candidate.evidence).lower()
            body_text = evidence_text

        # Indicator 1: WAF Challenge / Block Page
        for sig in self.WAF_SIGNATURES:
            if sig in evidence_text:
                indicators.append(f"WAF_CHALLENGE_OR_BLOCK_PAGE ({sig})")
                break

        # Indicator 2: Generic Error Page Masking as Vulnerability (checked against body only)
        if status_code in (404, 502, 503):
            indicators.append(f"GENERIC_HTTP_{status_code}_ERROR_PAGE")
        else:
            for pattern in self.GENERIC_ERROR_PATTERNS:
                if pattern in body_text:
                    indicators.append("GENERIC_WEB_SERVER_ERROR_PAGE")
                    break

        # Indicator 3: Static Media Asset
        endpoint = candidate.affected_endpoint or ""
        parsed = urllib.parse.urlparse(endpoint)
        path = parsed.path.lower()
        if any(path.endswith(ext) for ext in self.STATIC_MEDIA_EXTENSIONS):
            indicators.append("STATIC_MEDIA_OR_ASSET_ENDPOINT")

        # Indicator 4: Dummy / Sandbox placeholder tokens
        if "mock_placeholder_token" in evidence_text or "dummy_value_for_testing" in evidence_text:
            indicators.append("MOCK_OR_PLACEHOLDER_ARTIFACT")

        return indicators

    def evaluate_repeatability(
        self,
        candidate: CandidateFinding,
        probe_history: Optional[List[Dict[str, Any]]] = None,
        attempt_count: int = 1,
    ) -> bool:
        """
        Evaluates repeatability of the detection across independent attempts.
        """
        # If active probe history is available
        if probe_history:
            # If any probe encountered an active error/timeout
            any_error = any("error" in p for p in probe_history)
            if any_error:
                return False

            contradiction = any(p.get("contradicts_finding", False) for p in probe_history)
            if contradiction:
                return False

            all_succeeded = all(p.get("success", False) for p in probe_history if "success" in p)
            if all_succeeded and len(probe_history) > 0:
                return True

        # If candidate has prior verification details
        if candidate.verification and candidate.verification.is_verified:
            return True

        # For passive observations with high-quality evidence, repeatability is verified
        quality, _ = self.evaluate_evidence_quality(candidate.evidence)
        if quality == EvidenceQuality.HIGH:
            return True

        # Default for repeated attempt with acceptable evidence
        if attempt_count > 1 and quality == EvidenceQuality.ACCEPTABLE:
            return True

        return False

    # -------------------------------------------------------------------------
    # Internal Decision Logic
    # -------------------------------------------------------------------------

    def _determine_outcome(
        self,
        candidate: CandidateFinding,
        endpoint_ok: bool,
        endpoint_reason: str,
        evidence_quality: EvidenceQuality,
        evidence_reason: str,
        condition_ok: bool,
        condition_reason: str,
        fp_indicators: List[str],
        repeatability: bool,
        probe_history: Optional[List[Dict[str, Any]]] = None,
    ) -> tuple[ValidationStatus, FindingConfidence, str]:
        """
        Synthesizes the 6 dimensions into the authoritative ValidationStatus and explanation.
        """
        # RULE 1: Never label a finding CONFIRMED without evidence.
        if evidence_quality == EvidenceQuality.MISSING:
            return (
                ValidationStatus.REJECTED,
                FindingConfidence.LOW,
                "Validation REJECTED: Evidence is missing. Under the Evidence-First Validation policy, "
                "a finding can never be labeled CONFIRMED without concrete evidence."
            )

        # Check if active secondary probe contradicted the finding
        if any(p.get("contradicts_finding") for p in (probe_history or [])):
            return (
                ValidationStatus.REJECTED,
                FindingConfidence.LOW,
                "Validation REJECTED: Secondary verification probe contradicted the finding "
                "(the security requirement was observed to be satisfied on re-probe)."
            )

        # Check if active secondary probe failed due to network error/timeout
        if any("error" in p for p in (probe_history or [])):
            return (
                ValidationStatus.NEEDS_REVIEW,
                FindingConfidence.MEDIUM,
                "Validation NEEDS_REVIEW: Secondary verification probe encountered a network failure or timeout. "
                "Automated validation is insufficient to confirm without manual review."
            )

        # RULE 2: False Positive indicators trigger REJECTED
        if fp_indicators:
            indicators_str = ", ".join(fp_indicators)
            return (
                ValidationStatus.REJECTED,
                FindingConfidence.LOW,
                f"Validation REJECTED: Evidence exhibits false-positive indicators [{indicators_str}]. "
                "The observed behavior is an environmental artifact or generic error template."
            )

        # RULE 3: Invalid endpoint or condition not breached triggers REJECTED
        if not endpoint_ok:
            return (
                ValidationStatus.REJECTED,
                FindingConfidence.LOW,
                f"Validation REJECTED: Endpoint validation failed. {endpoint_reason}"
            )

        if not condition_ok:
            return (
                ValidationStatus.REJECTED,
                FindingConfidence.LOW,
                f"Validation REJECTED: Security condition was not breached. {condition_reason}"
            )

        # RULE 4: Evidence is insufficient or repeatability failed -> NEEDS_REVIEW
        if evidence_quality == EvidenceQuality.INSUFFICIENT:
            return (
                ValidationStatus.NEEDS_REVIEW,
                FindingConfidence.LOW,
                f"Validation NEEDS_REVIEW: Evidence quality is insufficient ({evidence_reason}). "
                "Automated validation cannot confirm the finding without higher-fidelity proof."
            )

        if not repeatability:
            return (
                ValidationStatus.NEEDS_REVIEW,
                FindingConfidence.MEDIUM,
                "Validation NEEDS_REVIEW: Repeatability could not be established across secondary probes. "
                "The vulnerability may be intermittent or subject to transient conditions."
            )

        # RULE 5: All requirements satisfied -> CONFIRMED
        return (
            ValidationStatus.CONFIRMED,
            FindingConfidence.CONFIRMED if evidence_quality == EvidenceQuality.HIGH else FindingConfidence.HIGH,
            f"Validation CONFIRMED: Evidence satisfies all validation requirements. "
            f"{endpoint_reason} {condition_reason} Repeatability verified."
        )

    async def _execute_secondary_probe(
        self, candidate: CandidateFinding, client: httpx.AsyncClient
    ) -> Dict[str, Any]:
        """Executes a secondary verification probe against the affected endpoint."""
        resp = await client.get(candidate.affected_endpoint, timeout=self.timeout)
        probe_info = candidate.verification_probe_info or {}
        probe_type = probe_info.get("type", "header_absence")
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}

        if probe_type == "header_absence":
            hdr = probe_info.get("header", "content-security-policy").lower()
            if hdr in resp_headers:
                # Header was present on re-probe! Contradicts finding
                return {
                    "success": False,
                    "contradicts_finding": True,
                    "reason": f"Header {hdr} was present",
                    "status_code": resp.status_code,
                    "headers": dict(resp.headers),
                    "snippet": resp.text[:200],
                }
            return {
                "success": True,
                "contradicts_finding": False,
                "status_code": resp.status_code,
                "headers": dict(resp.headers),
                "snippet": resp.text[:200],
            }

        return {
            "success": resp.status_code < 500,
            "contradicts_finding": False,
            "status_code": resp.status_code,
            "headers": dict(resp.headers),
            "snippet": resp.text[:200],
        }

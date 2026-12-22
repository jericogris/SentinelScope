"""
Evidence-First Validation Gate Unit Tests
Tests the validation lifecycle:
DETECTED -> VALIDATING -> CONFIRMED / REJECTED / NEEDS_REVIEW

Verifies the 5 required dimensions:
1. Confirmed detections
2. Rejected false positives
3. Uncertain (needs review) detections
4. Missing evidence (Never label a finding CONFIRMED without evidence)
5. Repeated validation cycles
"""
import pytest
import httpx
from datetime import datetime, timezone

from shared.enums import (
    ValidationStatus,
    EvidenceQuality,
    FindingStatus,
    FindingConfidence,
    OWASPCategory,
    SeverityLevel,
)
from shared.models import HttpEvidence, ValidationResult
from assessment_engine.core.base_analyzer import CandidateFinding
from assessment_engine.validation.engine import ValidationEngine


@pytest.fixture
def engine():
    return ValidationEngine(timeout=3.0)


def create_sample_candidate(
    title: str = "Missing Content-Security-Policy",
    rule_id: str = "RULE-SEC-001",
    endpoint: str = "https://staging.target.internal/dashboard",
    evidence: any = None,
    confidence: FindingConfidence = FindingConfidence.HIGH,
    status: FindingStatus = FindingStatus.DETECTED,
) -> CandidateFinding:
    return CandidateFinding(
        title=title,
        description="The HTTP response headers do not enforce a Content-Security-Policy.",
        owasp_category=OWASPCategory.A05_SECURITY_MISCONFIGURATION,
        rule_id=rule_id,
        asvs_control="V14.4.1",
        affected_endpoint=endpoint,
        confidence=confidence,
        status=status,
        evidence=evidence,
        remediation_advice="Configure the Content-Security-Policy header.",
        verification_probe_info={
            "type": "header_absence",
            "header": "content-security-policy"
        }
    )


class TestEvidenceFirstValidationGate:
    """Tests covering all requirements of the Evidence-First Validation Gate."""

    # -------------------------------------------------------------------------
    # 1. Confirmed Validation Tests
    # -------------------------------------------------------------------------
    def test_validation_confirmed_with_high_quality_evidence(self, engine):
        evidence = HttpEvidence(
            endpoint="https://staging.target.internal/dashboard",
            method="GET",
            response_status=200,
            response_headers={
                "content-type": "text/html; charset=utf-8",
                "server": "nginx/1.22.0",
                "x-frame-options": "DENY",
            },
            response_snippet="<!DOCTYPE html><html><head><title>App</title></head><body>Dashboard</body></html>",
            timestamp=datetime.now(timezone.utc),
        )

        candidate = create_sample_candidate(evidence=evidence)
        assert candidate.status in (FindingStatus.DETECTED, FindingStatus.POTENTIAL_WEAKNESS)

        result: ValidationResult = engine.validate_sync(
            candidate,
            scope_allowed_domains=["staging.target.internal"]
        )

        # Lifecycle checks
        assert result.result == ValidationStatus.CONFIRMED
        assert candidate.status == FindingStatus.CONFIRMED
        assert candidate.validation_result == result

        # ValidationResult fields
        assert result.confidence in (FindingConfidence.CONFIRMED, FindingConfidence.HIGH)
        assert result.evidence is not None
        assert "CONFIRMED" in result.explanation
        assert result.validator == "EvidenceFirstValidationEngine"
        assert result.timestamp is not None

        # Evaluated criteria checks
        assert result.repeatability is True
        assert result.evidence_quality == EvidenceQuality.HIGH
        assert result.false_positive_indicators == []
        assert result.affected_endpoint == "https://staging.target.internal/dashboard"

    # -------------------------------------------------------------------------
    # 2. Rejected Validation Tests (False Positive Detection)
    # -------------------------------------------------------------------------
    def test_validation_rejected_due_to_waf_challenge_indicator(self, engine):
        evidence = {
            "response_status": 403,
            "response_headers": {"server": "cloudflare", "cf-ray": "8d3e9140fa12"},
            "response_snippet": "<html><title>Attention Required! | Cloudflare</title><body>Please verify you are human</body></html>",
        }
        candidate = create_sample_candidate(evidence=evidence)

        result: ValidationResult = engine.validate_sync(candidate)

        assert result.result == ValidationStatus.REJECTED
        assert candidate.status == FindingStatus.REJECTED
        assert len(result.false_positive_indicators) > 0
        assert any("WAF_CHALLENGE" in ind for ind in result.false_positive_indicators)
        assert "false-positive" in result.explanation.lower()

    def test_validation_rejected_due_to_generic_error_page(self, engine):
        evidence = {
            "response_status": 404,
            "response_headers": {"content-type": "text/html"},
            "response_snippet": "<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>",
        }
        candidate = create_sample_candidate(evidence=evidence)

        result: ValidationResult = engine.validate_sync(candidate)

        assert result.result == ValidationStatus.REJECTED
        assert candidate.status == FindingStatus.REJECTED
        assert any("GENERIC_HTTP_404_ERROR_PAGE" in ind or "GENERIC_WEB_SERVER_ERROR_PAGE" in ind for ind in result.false_positive_indicators)

    def test_validation_rejected_when_security_condition_not_breached(self, engine):
        # Candidate claimed CSP was missing, but response headers actually contain CSP!
        evidence = {
            "response_status": 200,
            "response_headers": {
                "content-type": "text/html",
                "content-security-policy": "default-src 'self'",
            },
            "response_snippet": "<html><body>Hello</body></html>",
        }
        candidate = create_sample_candidate(evidence=evidence)

        result: ValidationResult = engine.validate_sync(candidate)

        assert result.result == ValidationStatus.REJECTED
        assert candidate.status == FindingStatus.REJECTED
        assert "not breached" in result.explanation.lower() or "found in response" in result.explanation.lower()

    def test_validation_rejected_due_to_out_of_scope_endpoint(self, engine):
        evidence = {"response_status": 200, "response_headers": {"server": "nginx"}}
        candidate = create_sample_candidate(
            endpoint="https://external-tracker.cdn-analytics.com/tag.js",
            evidence=evidence
        )

        result: ValidationResult = engine.validate_sync(
            candidate,
            scope_allowed_domains=["app.mycompany.internal"]
        )

        assert result.result == ValidationStatus.REJECTED
        assert candidate.status == FindingStatus.REJECTED
        assert "outside authorized scope" in result.explanation.lower()

    # -------------------------------------------------------------------------
    # 3. Uncertain (NEEDS_REVIEW) Validation Tests
    # -------------------------------------------------------------------------
    def test_validation_uncertain_due_to_insufficient_evidence(self, engine):
        # Extremely brief/trivial evidence lacking headers, status, or proof snippet
        evidence = "brief"
        candidate = create_sample_candidate(evidence=evidence)

        result: ValidationResult = engine.validate_sync(candidate)

        assert result.result == ValidationStatus.NEEDS_REVIEW
        assert candidate.status == FindingStatus.NEEDS_REVIEW
        assert result.evidence_quality == EvidenceQuality.INSUFFICIENT
        assert "NEEDS_REVIEW" in result.explanation

    @pytest.mark.asyncio
    async def test_validation_uncertain_when_secondary_probe_fails(self, engine):
        # When secondary active probe experiences connection failure/timeout
        candidate = create_sample_candidate(
            evidence="Initial detection observed during automated crawl."
        )

        def error_handler(request):
            raise httpx.ConnectTimeout("Network connection timed out during validation")

        transport = httpx.MockTransport(error_handler)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await engine.validate(candidate, client=client)

        assert result.result == ValidationStatus.NEEDS_REVIEW
        assert candidate.status == FindingStatus.NEEDS_REVIEW

    # -------------------------------------------------------------------------
    # 4. Missing Evidence Invariant Tests: Never CONFIRMED without evidence
    # -------------------------------------------------------------------------
    @pytest.mark.parametrize("empty_evidence", [
        None,
        {},
        "",
        "   ",
    ])
    def test_validation_missing_evidence_is_never_confirmed(self, engine, empty_evidence):
        candidate = create_sample_candidate(evidence=empty_evidence)

        result: ValidationResult = engine.validate_sync(candidate)

        # Invariant: Under no circumstances can a finding without evidence be CONFIRMED
        assert result.result != ValidationStatus.CONFIRMED
        assert result.result == ValidationStatus.REJECTED
        assert result.evidence_quality == EvidenceQuality.MISSING
        assert "never be labeled CONFIRMED without" in result.explanation

    # -------------------------------------------------------------------------
    # 5. Repeated Validation Cycle Tests
    # -------------------------------------------------------------------------
    def test_repeated_validation_increments_attempt_count_and_tracks_repeatability(self, engine):
        evidence = HttpEvidence(
            endpoint="https://staging.target.internal/api/v1/auth",
            method="GET",
            response_status=200,
            response_headers={"server": "express"},
            response_snippet="{\"status\":\"ok\"}",
            timestamp=datetime.now(timezone.utc),
        )
        candidate = create_sample_candidate(
            endpoint="https://staging.target.internal/api/v1/auth",
            evidence=evidence
        )

        # Attempt 1
        res1 = engine.validate_sync(candidate)
        assert res1.attempt_count == 1
        assert res1.result == ValidationStatus.CONFIRMED
        assert candidate.validation_result.attempt_count == 1

        # Attempt 2 (Repeated Validation)
        res2 = engine.validate_sync(candidate)
        assert res2.attempt_count == 2
        assert res2.result == ValidationStatus.CONFIRMED
        assert res2.repeatability is True
        assert candidate.validation_result.attempt_count == 2

        # Attempt 3 (Repeated Validation)
        res3 = engine.validate_sync(candidate)
        assert res3.attempt_count == 3
        assert res3.result == ValidationStatus.CONFIRMED
        assert res3.repeatability is True

    # -------------------------------------------------------------------------
    # 6. Active Secondary Probe Validation
    # -------------------------------------------------------------------------
    @pytest.mark.asyncio
    async def test_active_secondary_probe_confirms_vulnerability(self, engine):
        candidate = create_sample_candidate(
            evidence="Crawl observation"
        )

        def mock_handler(request):
            # Target response on re-probe STILL omits Content-Security-Policy
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html", "Server": "Nginx"},
                text="<html><body>Secure Dashboard</body></html>"
            )

        transport = httpx.MockTransport(mock_handler)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await engine.validate(candidate, client=client)

        assert result.result == ValidationStatus.CONFIRMED
        assert candidate.status == FindingStatus.CONFIRMED
        assert result.repeatability is True

    @pytest.mark.asyncio
    async def test_active_secondary_probe_rejects_remediated_header(self, engine):
        candidate = create_sample_candidate(
            evidence="Initial crawl missed CSP"
        )

        def mock_handler(request):
            # Target response on re-probe HAS Content-Security-Policy (remediated/anomaly)
            return httpx.Response(
                200,
                headers={
                    "Content-Type": "text/html",
                    "Content-Security-Policy": "default-src 'self'"
                },
                text="<html><body>Patched Page</body></html>"
            )

        transport = httpx.MockTransport(mock_handler)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await engine.validate(candidate, client=client)

        assert result.result == ValidationStatus.REJECTED
        assert candidate.status == FindingStatus.REJECTED
        assert result.repeatability is False

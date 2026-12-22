"""
Two-Phase Verifier Unit Tests
Verifies secondary confirmation and false-positive dismissal.
"""
import pytest
import httpx
from assessment_engine.validation.verifier import TwoPhaseVerifier
from assessment_engine.core.base_analyzer import CandidateFinding
from shared.enums import FindingStatus, OWASPCategory


@pytest.mark.asyncio
async def test_verifier_confirms_missing_header():
    verifier = TwoPhaseVerifier()
    candidate = CandidateFinding(
        title="Missing CSP",
        description="CSP missing",
        owasp_category=OWASPCategory.A05_SECURITY_MISCONFIGURATION,
        affected_endpoint="https://example.com/",
        remediation_advice="Add CSP",
        verification_probe_info={
            "type": "header_absence",
            "header": "content-security-policy"
        }
    )

    def handler(request):
        # Secondary probe still has no CSP
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text="Page")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        verified = await verifier.verify(candidate, client)

    assert verified.status == FindingStatus.CONFIRMED_FINDING
    assert verified.verification.is_verified is True
    assert verified.verification.reproducible_curl is not None


@pytest.mark.asyncio
async def test_verifier_marks_false_positive_when_fixed_on_retest():
    verifier = TwoPhaseVerifier()
    candidate = CandidateFinding(
        title="Missing CSP",
        description="CSP missing",
        owasp_category=OWASPCategory.A05_SECURITY_MISCONFIGURATION,
        affected_endpoint="https://example.com/",
        remediation_advice="Add CSP",
        verification_probe_info={
            "type": "header_absence",
            "header": "content-security-policy"
        }
    )

    def handler(request):
        # Secondary probe returns CSP header (e.g. transient anomaly or fixed)
        return httpx.Response(200, headers={"Content-Security-Policy": "default-src 'self'"}, text="Page")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        verified = await verifier.verify(candidate, client)

    assert verified.status == FindingStatus.FALSE_POSITIVE
    assert verified.verification.is_verified is False

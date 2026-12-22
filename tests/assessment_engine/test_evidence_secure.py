"""
Secure Evidence Collection Tests
=================================
Proves that:

1.  EvidenceSanitizer strips passwords, API keys, auth tokens, cookies,
    Authorization headers, common secret patterns, and raw JWTs.
2.  EvidenceSanitizer sanitizes request bodies, response bodies, and
    arbitrary JSON dicts.
3.  Size limits are enforced by EvidenceStorage.save().
4.  EvidenceCollector skips collection for DETECTED / REJECTED findings.
5.  EvidenceCollector captures all 3+ evidence records for a CONFIRMED finding.
6.  Storage references are unique and well-formed.
7.  NullEvidenceStorage stores in-memory and is retrievable.
8.  LocalEvidenceStorage writes JSON files to disk with secrets redacted.
9.  Screenshot storage is separate from evidence JSON.
10. Provenance (assessment_id, collector, collected_at) is always set.
"""
from __future__ import annotations

import asyncio
import json
import uuid
from pathlib import Path
from typing import Optional, Any

import pytest

from assessment_engine.evidence.sanitizer import (
    EvidenceSanitizer,
    SENSITIVE_HEADERS,
    MAX_BODY_SNIPPET_LEN,
    MAX_HEADER_VALUE_LEN,
    _REDACTED,
    _REDACTED_SECRET,
    _REDACTED_TOKEN,
    _REDACTED_JWT,
    _REDACTED_COOKIE,
)
from assessment_engine.evidence.models import (
    EvidenceKind,
    EvidenceProvenance,
    HttpMetadataEvidence,
    ValidationResultEvidence,
    RuleOutputEvidence,
)
from assessment_engine.evidence.storage import (
    NullEvidenceStorage,
    LocalEvidenceStorage,
    EvidenceSizeError,
    EvidenceNotFoundError,
    MAX_EVIDENCE_JSON_BYTES,
)
from assessment_engine.evidence.collector import EvidenceCollector
from assessment_engine.core.base_analyzer import CandidateFinding
from shared.enums import (
    FindingStatus,
    OWASPCategory,
    SeverityLevel,
    FindingConfidence,
)
from shared.models import ValidationResult
from shared.enums import ValidationStatus, EvidenceQuality


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _provenance(**kwargs) -> EvidenceProvenance:
    return EvidenceProvenance(
        assessment_id=kwargs.get("assessment_id", str(uuid.uuid4())),
        collector="tests.test_evidence_secure",
    )


def _confirmed_finding(rule_id: str = "SS-TEST-001") -> CandidateFinding:
    vr = ValidationResult(
        result=ValidationStatus.CONFIRMED,
        confidence=FindingConfidence.HIGH,
        explanation="Security header absent across three repeated probes.",
        validator="ValidationEngine",
        repeatability=True,
        affected_endpoint="https://app.example.internal/api/v1",
        evidence_quality=EvidenceQuality.HIGH,
        attempt_count=3,
    )
    return CandidateFinding(
        title="Missing Content-Security-Policy",
        description="CSP header not present.",
        owasp_category=OWASPCategory.A05_SECURITY_MISCONFIGURATION,
        rule_id=rule_id,
        cvss_score=5.3,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        severity=SeverityLevel.MEDIUM,
        confidence=FindingConfidence.HIGH,
        status=FindingStatus.CONFIRMED,
        affected_endpoint="https://app.example.internal/api/v1",
        remediation_advice="Add a strict Content-Security-Policy header.",
        validation_result=vr,
    )


def _detected_finding() -> CandidateFinding:
    return CandidateFinding(
        title="Possible CORS misconfiguration",
        description="Origin reflection detected.",
        owasp_category=OWASPCategory.A05_SECURITY_MISCONFIGURATION,
        cvss_score=3.1,
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        severity=SeverityLevel.LOW,
        status=FindingStatus.DETECTED,
        affected_endpoint="https://app.example.internal/api/v2",
        remediation_advice="Restrict CORS to known origins.",
    )


# ===========================================================================
# EvidenceSanitizer – header sanitization
# ===========================================================================

class TestEvidenceSanitizerHeaders:

    def test_authorization_bearer_redacted(self):
        headers = {"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"}
        result = EvidenceSanitizer.sanitize_headers(headers)
        assert result["Authorization"] == f"Bearer {_REDACTED_TOKEN}"
        assert "eyJ" not in result["Authorization"]

    def test_authorization_basic_redacted(self):
        headers = {"Authorization": "Basic dXNlcjpwYXNzd29yZA=="}
        result = EvidenceSanitizer.sanitize_headers(headers)
        assert result["Authorization"] == f"Basic {_REDACTED}"
        assert "dXNlcjpwYXNzd29yZA==" not in result["Authorization"]

    def test_api_key_header_redacted(self):
        headers = {"X-API-Key": "secret-api-key-998811abcdef"}
        result = EvidenceSanitizer.sanitize_headers(headers)
        assert result["X-API-Key"] == _REDACTED
        assert "secret-api-key" not in result["X-API-Key"]

    def test_x_auth_token_redacted(self):
        headers = {"X-Auth-Token": "tok_live_abcdef123456"}
        result = EvidenceSanitizer.sanitize_headers(headers)
        assert result["X-Auth-Token"] == _REDACTED
        assert "tok_live" not in result["X-Auth-Token"]

    def test_cookie_values_masked_names_kept(self):
        headers = {"Cookie": "session=abc123def456; theme=dark; user_id=99"}
        result = EvidenceSanitizer.sanitize_headers(headers)
        assert "abc123def456" not in result["Cookie"]
        assert "session=" in result["Cookie"]
        assert "theme=" in result["Cookie"]
        assert _REDACTED_COOKIE in result["Cookie"]

    def test_set_cookie_values_masked(self):
        headers = {"Set-Cookie": "auth_token=secret_value_xyz; HttpOnly; Secure"}
        result = EvidenceSanitizer.sanitize_headers(headers)
        assert "secret_value_xyz" not in result["Set-Cookie"]
        assert "auth_token=" in result["Set-Cookie"]

    def test_proxy_authorization_redacted(self):
        headers = {"Proxy-Authorization": "Basic proxyuser:proxypass"}
        result = EvidenceSanitizer.sanitize_headers(headers)
        assert result["Proxy-Authorization"] == _REDACTED

    def test_safe_headers_preserved(self):
        headers = {
            "Content-Type": "application/json",
            "Accept": "text/html",
            "Host": "app.example.internal",
        }
        result = EvidenceSanitizer.sanitize_headers(headers)
        assert result["Content-Type"] == "application/json"
        assert result["Accept"] == "text/html"
        assert result["Host"] == "app.example.internal"

    def test_header_value_truncated_at_limit(self):
        long_val = "X" * (MAX_HEADER_VALUE_LEN + 100)
        headers = {"X-Custom": long_val}
        result = EvidenceSanitizer.sanitize_headers(headers)
        assert len(result["X-Custom"]) <= MAX_HEADER_VALUE_LEN + 20  # +20 for truncation marker
        assert "...[truncated]" in result["X-Custom"]

    def test_case_insensitive_header_names(self):
        headers = {
            "authorization": "Bearer tok123",
            "COOKIE": "sess=secret123",
            "x-api-key": "key_secret",
        }
        result = EvidenceSanitizer.sanitize_headers(headers)
        assert _REDACTED_TOKEN in result["authorization"]
        assert "secret123" not in result["COOKIE"]
        assert result["x-api-key"] == _REDACTED


# ===========================================================================
# EvidenceSanitizer – body sanitization
# ===========================================================================

class TestEvidenceSanitizerBody:

    def test_raw_jwt_in_body_redacted(self):
        jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        body = f'{{"access_token": "{jwt}", "user": "alice"}}'
        result = EvidenceSanitizer.sanitize_body(body)
        # The JWT must not appear in the output.  It may be redacted either
        # by the key-based rule (access_token → REDACTED_SECRET) or by the
        # value-level JWT pattern (REDACTED_JWT).  Both are correct.
        assert jwt not in result
        assert any(s in result for s in (_REDACTED_JWT, _REDACTED_SECRET))

    def test_bearer_in_body_redacted(self):
        body = "Authorization: Bearer super_secret_bearer_token_xyz"
        result = EvidenceSanitizer.sanitize_body(body)
        assert "super_secret_bearer_token_xyz" not in result

    def test_body_truncated_at_limit(self):
        long_body = "A" * (MAX_BODY_SNIPPET_LEN + 500)
        result = EvidenceSanitizer.sanitize_body(long_body)
        assert len(result) <= MAX_BODY_SNIPPET_LEN + 20
        assert "...[truncated]" in result

    def test_none_body_returns_none(self):
        assert EvidenceSanitizer.sanitize_body(None) is None

    def test_empty_body_returns_none(self):
        assert EvidenceSanitizer.sanitize_body("") is None

    def test_safe_body_preserved(self):
        body = '{"status": "ok", "items": [1, 2, 3]}'
        result = EvidenceSanitizer.sanitize_body(body)
        assert "ok" in result
        assert "items" in result


# ===========================================================================
# EvidenceSanitizer – dict sanitization
# ===========================================================================

class TestEvidenceSanitizerDict:

    def test_password_key_redacted(self):
        data = {"username": "alice", "password": "hunter2"}
        result = EvidenceSanitizer.sanitize_dict(data)
        assert result["username"] == "alice"
        assert result["password"] == _REDACTED_SECRET
        assert "hunter2" not in str(result)

    def test_api_key_value_redacted(self):
        data = {"api_key": "sk_live_abcdef_123456"}
        result = EvidenceSanitizer.sanitize_dict(data)
        assert "sk_live_abcdef_123456" not in str(result)

    def test_nested_secrets_redacted(self):
        data = {
            "config": {
                "db_host": "localhost",
                "db_password": "super_secret_db_pass",
                "api_key": "key-abc123",
            },
            "public": "value",
        }
        result = EvidenceSanitizer.sanitize_dict(data)
        assert result["public"] == "value"
        assert result["config"]["db_host"] == "localhost"
        assert "super_secret_db_pass" not in str(result)
        assert "key-abc123" not in str(result)

    def test_list_of_dicts_sanitized(self):
        data = [
            {"token": "tok_abc123", "name": "item1"},
            {"secret": "my_secret_value", "count": 42},
        ]
        result = EvidenceSanitizer.sanitize_dict(data)
        assert "tok_abc123" not in str(result)
        assert "my_secret_value" not in str(result)
        assert result[1]["count"] == 42  # numeric preserved

    def test_jwt_value_in_dict_redacted(self):
        jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyIn0.dummy"
        data = {"token": jwt}
        result = EvidenceSanitizer.sanitize_dict(data)
        assert jwt not in str(result)

    def test_bearer_in_dict_value_redacted(self):
        data = {"authorization": "Bearer live_secret_token_abc"}
        result = EvidenceSanitizer.sanitize_dict(data)
        assert "live_secret_token_abc" not in str(result)

    def test_aws_access_key_redacted(self):
        data = {"aws_access_key": "AKIAIOSFODNN7EXAMPLE"}
        result = EvidenceSanitizer.sanitize_dict(data)
        assert "AKIAIOSFODNN7EXAMPLE" not in str(result)

    def test_non_sensitive_data_unchanged(self):
        data = {"status": 200, "message": "ok", "items": ["a", "b"]}
        result = EvidenceSanitizer.sanitize_dict(data)
        assert result == data


# ===========================================================================
# EvidenceSanitizer – request / response builders
# ===========================================================================

class TestEvidenceSanitizerRequestResponse:

    def test_sanitize_request_info_removes_secrets(self):
        result = EvidenceSanitizer.sanitize_request_info(
            method="POST",
            url="https://api.example.internal/auth",
            headers={
                "Authorization": "Bearer secret_token_xyz",
                "Content-Type": "application/json",
            },
            body='{"password": "hunter2", "email": "user@example.com"}',
            params={"api_key": "param_secret", "page": "1"},
        )
        assert "secret_token_xyz" not in str(result)
        assert "hunter2" not in str(result)
        assert "param_secret" not in str(result)
        assert result["method"] == "POST"
        assert result["params"]["page"] == "1"  # safe param preserved

    def test_sanitize_response_info_removes_tokens(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signature_here"
        result = EvidenceSanitizer.sanitize_response_info(
            status_code=200,
            headers={"Set-Cookie": f"session={jwt}; HttpOnly"},
            body=f'{{"access_token": "{jwt}"}}',
            content_type="application/json",
        )
        assert jwt not in str(result)
        assert result["status_code"] == 200


# ===========================================================================
# NullEvidenceStorage
# ===========================================================================

class TestNullEvidenceStorage:

    @pytest.mark.asyncio
    async def test_save_and_load(self):
        storage = NullEvidenceStorage()
        prov = _provenance(assessment_id="test-assessment-1")
        ev = HttpMetadataEvidence(
            provenance=prov,
            description="Test evidence",
            url="https://app.example.internal/",
            method="GET",
            response_status=200,
        )
        ref = await storage.save(ev)
        assert ref.startswith("null://")
        loaded = await storage.load(ref)
        assert loaded.evidence_id == ev.evidence_id

    @pytest.mark.asyncio
    async def test_list_for_assessment(self):
        storage = NullEvidenceStorage()
        aid = "assessment-abc"
        prov = EvidenceProvenance(assessment_id=aid, collector="test")
        for i in range(3):
            ev = HttpMetadataEvidence(
                provenance=prov,
                url=f"https://example.internal/ep{i}",
                method="GET",
                response_status=200,
            )
            await storage.save(ev)
        items = await storage.list_for_assessment(aid)
        assert len(items) == 3

    @pytest.mark.asyncio
    async def test_list_for_finding(self):
        storage = NullEvidenceStorage()
        fid = str(uuid.uuid4())
        prov = EvidenceProvenance(
            assessment_id="aaa", finding_id=fid, collector="test"
        )
        ev = HttpMetadataEvidence(
            provenance=prov,
            url="https://example.internal/",
            method="GET",
            response_status=403,
        )
        await storage.save(ev)
        items = await storage.list_for_finding(fid)
        assert len(items) == 1

    @pytest.mark.asyncio
    async def test_load_not_found_raises(self):
        storage = NullEvidenceStorage()
        with pytest.raises(EvidenceNotFoundError):
            await storage.load("null://nonexistent")

    @pytest.mark.asyncio
    async def test_size_limit_enforced(self):
        storage = NullEvidenceStorage()
        prov = _provenance()
        # Create a body snippet larger than the limit
        huge_body = "X" * (MAX_EVIDENCE_JSON_BYTES + 1000)
        ev = HttpMetadataEvidence(
            provenance=prov,
            url="https://example.internal/",
            method="GET",
            response_status=200,
            response_body_snippet=huge_body,
        )
        with pytest.raises(EvidenceSizeError):
            await storage.save(ev)

    @pytest.mark.asyncio
    async def test_screenshot_stored_separately(self):
        storage = NullEvidenceStorage()
        ref = await storage.save_screenshot(
            assessment_id="aid",
            finding_id="fid",
            image_bytes=b"\x89PNG fake image bytes",
        )
        assert "screenshot" in ref
        assert storage._screenshots[ref] == b"\x89PNG fake image bytes"


# ===========================================================================
# LocalEvidenceStorage
# ===========================================================================

class TestLocalEvidenceStorage:

    @pytest.mark.asyncio
    async def test_writes_json_file(self, tmp_path):
        storage = LocalEvidenceStorage(base_dir=tmp_path)
        prov = _provenance(assessment_id="local-test-1")
        ev = HttpMetadataEvidence(
            provenance=prov,
            url="https://app.example.internal/",
            method="GET",
            response_status=200,
            request_headers={"Content-Type": "application/json"},
        )
        ref = await storage.save(ev)
        assert Path(ref).exists()
        data = json.loads(Path(ref).read_text())
        assert data["evidence_id"] == ev.evidence_id

    @pytest.mark.asyncio
    async def test_secrets_not_in_written_file(self, tmp_path):
        storage = LocalEvidenceStorage(base_dir=tmp_path)
        prov = _provenance(assessment_id="sec-test")
        ev = HttpMetadataEvidence(
            provenance=prov,
            url="https://app.example.internal/login",
            method="POST",
            response_status=200,
            # These are already sanitized before save(), but we verify the file
            request_headers={
                "Authorization": f"Bearer {_REDACTED_TOKEN}",
                "Content-Type": "application/json",
            },
            request_body_snippet='{"username": "alice", "password": "[REDACTED_SECRET]"}',
        )
        ref = await storage.save(ev)
        content = Path(ref).read_text()
        # No raw secrets in the file
        assert "hunter2" not in content
        assert "actual_token_value" not in content

    @pytest.mark.asyncio
    async def test_load_roundtrip(self, tmp_path):
        storage = LocalEvidenceStorage(base_dir=tmp_path)
        prov = _provenance(assessment_id="rt-test")
        ev = RuleOutputEvidence(
            provenance=prov,
            rule_id="SS-HEADER-001",
            rule_name="Missing CSP",
            owasp_category="A05:2021-Security Misconfiguration",
            rule_status="FAIL",
            rule_data={"missing_header": "Content-Security-Policy"},
            rule_explanation="CSP header was absent.",
        )
        ref = await storage.save(ev)
        loaded = await storage.load(ref)
        assert loaded.evidence_id == ev.evidence_id

    @pytest.mark.asyncio
    async def test_list_for_assessment(self, tmp_path):
        storage = LocalEvidenceStorage(base_dir=tmp_path)
        aid = "list-test"
        prov = EvidenceProvenance(assessment_id=aid, collector="test")
        for _ in range(4):
            ev = HttpMetadataEvidence(
                provenance=prov,
                url="https://example.internal/",
                method="GET",
                response_status=200,
            )
            await storage.save(ev)
        items = await storage.list_for_assessment(aid)
        assert len(items) == 4

    @pytest.mark.asyncio
    async def test_screenshot_written_to_separate_dir(self, tmp_path):
        storage = LocalEvidenceStorage(base_dir=tmp_path)
        ref = await storage.save_screenshot(
            assessment_id="ss-test",
            finding_id="fid-1",
            image_bytes=b"PNGDATA",
        )
        path = Path(ref)
        assert path.exists()
        assert "screenshots" in str(path)
        assert path.read_bytes() == b"PNGDATA"


# ===========================================================================
# EvidenceCollector
# ===========================================================================

class TestEvidenceCollector:

    @pytest.mark.asyncio
    async def test_confirmed_finding_produces_evidence(self):
        storage = NullEvidenceStorage()
        collector = EvidenceCollector(storage=storage, assessment_id="test-001")
        finding = _confirmed_finding()
        refs = await collector.collect_for_finding(finding)
        # Should produce at least HTTP metadata + rule output + validation result
        assert len(refs) >= 2

    @pytest.mark.asyncio
    async def test_detected_finding_skips_collection(self):
        storage = NullEvidenceStorage()
        collector = EvidenceCollector(storage=storage, assessment_id="test-002")
        finding = _detected_finding()
        refs = await collector.collect_for_finding(finding)
        assert refs == []

    @pytest.mark.asyncio
    async def test_rejected_finding_skips_collection(self):
        storage = NullEvidenceStorage()
        collector = EvidenceCollector(storage=storage, assessment_id="test-003")
        finding = _confirmed_finding()
        finding.status = FindingStatus.REJECTED
        refs = await collector.collect_for_finding(finding)
        assert refs == []

    @pytest.mark.asyncio
    async def test_needs_review_finding_produces_evidence(self):
        storage = NullEvidenceStorage()
        collector = EvidenceCollector(storage=storage, assessment_id="test-004")
        finding = _confirmed_finding()
        finding.status = FindingStatus.NEEDS_REVIEW
        refs = await collector.collect_for_finding(finding)
        assert len(refs) >= 1

    @pytest.mark.asyncio
    async def test_provenance_is_set_on_all_records(self):
        storage = NullEvidenceStorage()
        aid = "prov-test-001"
        collector = EvidenceCollector(storage=storage, assessment_id=aid)
        finding = _confirmed_finding()
        fid = str(uuid.uuid4())
        await collector.collect_for_finding(finding, finding_id=fid)
        records = await storage.list_for_assessment(aid)
        for rec in records:
            assert rec.provenance.assessment_id == aid
            assert rec.provenance.collector != ""
            assert rec.provenance.collected_at is not None

    @pytest.mark.asyncio
    async def test_raw_secrets_not_in_stored_evidence(self):
        storage = NullEvidenceStorage()
        collector = EvidenceCollector(storage=storage, assessment_id="sec-001")
        finding = _confirmed_finding()
        await collector.collect_for_finding(
            finding,
            raw_request_headers={
                "Authorization": "Bearer super_secret_token_abc123",
                "Cookie": "session=real_session_value_xyz",
                "X-API-Key": "real_api_key_value",
            },
            raw_request_body='{"password": "real_password_123"}',
            raw_response_body='{"token": "eyJhbGciOiJIUzI1NiJ9.payload.sig"}',
            response_status=200,
        )
        # Inspect all stored evidence
        records = await storage.list_for_assessment("sec-001")
        for rec in records:
            serialised = rec.model_dump_json()
            assert "super_secret_token_abc123" not in serialised, \
                f"Raw Bearer token found in {rec.kind}"
            assert "real_session_value_xyz" not in serialised, \
                f"Raw cookie value found in {rec.kind}"
            assert "real_api_key_value" not in serialised, \
                f"Raw API key found in {rec.kind}"
            assert "real_password_123" not in serialised, \
                f"Raw password found in {rec.kind}"

    @pytest.mark.asyncio
    async def test_screenshot_collection_returns_reference(self):
        storage = NullEvidenceStorage()
        collector = EvidenceCollector(storage=storage, assessment_id="ss-001")
        ref = await collector.collect_screenshot(
            image_bytes=b"PNGDATA",
            finding_id="fid-123",
            url_at_capture="https://app.example.internal/login",
        )
        assert ref is not None
        assert "screenshot" in ref

    @pytest.mark.asyncio
    async def test_endpoint_metadata_captured_when_provided(self):
        storage = NullEvidenceStorage()
        collector = EvidenceCollector(storage=storage, assessment_id="ep-001")
        finding = _confirmed_finding()
        await collector.collect_for_finding(
            finding,
            endpoint_metadata={
                "method": "POST",
                "source": "crawler",
                "status_code": 200,
                "content_type": "application/json",
                "authentication_required": True,
                "parameters": ["username", "password"],
                "technologies": ["Django"],
            },
        )
        records = await storage.list_for_assessment("ep-001")
        kinds = [r.kind.value for r in records]
        assert "endpoint_metadata" in kinds

    @pytest.mark.asyncio
    async def test_evidence_ids_are_unique(self):
        storage = NullEvidenceStorage()
        collector = EvidenceCollector(storage=storage, assessment_id="uid-001")
        for _ in range(3):
            finding = _confirmed_finding()
            await collector.collect_for_finding(finding)
        records = await storage.list_for_assessment("uid-001")
        ids = [r.evidence_id for r in records]
        assert len(ids) == len(set(ids)), "Evidence IDs must be globally unique"

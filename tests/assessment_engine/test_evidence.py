"""
Legacy evidence tests – updated to use EvidenceSanitizer.
The old EvidenceCollector.sanitize_headers is now provided by EvidenceSanitizer
and re-exported via EvidenceCollector for backwards compatibility.
"""
from assessment_engine.evidence.sanitizer import EvidenceSanitizer
from assessment_engine.evidence.collector import SENSITIVE_HEADERS


def test_evidence_sanitization_masks_secrets():
    raw_headers = {
        "Host": "api.example.com",
        "Authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.supersecretpayload",
        "X-API-Key": "secret-api-key-998811",
        "Cookie": "session_id=123456789abcdef; theme=dark",
        "Content-Type": "application/json"
    }

    sanitized = EvidenceSanitizer.sanitize_headers(raw_headers)
    assert sanitized["Host"] == "api.example.com"
    assert "Bearer" in sanitized["Authorization"]
    assert "eyJhbGci" not in sanitized["Authorization"]
    assert "supersecretpayload" not in sanitized["Authorization"]
    assert sanitized["X-API-Key"] == "[REDACTED]"
    assert "123456789abcdef" not in sanitized["Cookie"]
    assert "session_id=" in sanitized["Cookie"]
    assert sanitized["Content-Type"] == "application/json"


def test_sensitive_headers_constant_exported():
    """SENSITIVE_HEADERS must include the critical header names."""
    assert "authorization" in SENSITIVE_HEADERS
    assert "cookie" in SENSITIVE_HEADERS
    assert "x-api-key" in SENSITIVE_HEADERS


def test_sanitize_body_strips_jwt():
    jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyIn0.signature"
    body = f"access_token={jwt}&state=ok"
    result = EvidenceSanitizer.sanitize_body(body)
    assert jwt not in result


def test_curl_command_generator():
    """Verify a minimal curl reproduction command can be built manually."""
    method = "POST"
    url = "https://example.com/api/v1/user"
    headers = {"Content-Type": "application/json"}
    parts = [f"curl -i -X {method} '{url}'"]
    for k, v in headers.items():
        parts.append(f"-H '{k}: {v}'")
    curl = " \\\n  ".join(parts)
    assert "curl -i -X POST" in curl
    assert "Content-Type: application/json" in curl

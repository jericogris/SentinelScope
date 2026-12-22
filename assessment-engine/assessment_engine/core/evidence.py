"""
Evidence Collector
Captures, sanitizes, and formats cryptographic/HTTP proof for security findings.
"""
from datetime import datetime, timezone
from typing import Dict, Optional, Any
import re
from shared.models import HttpEvidence


SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "cookie",
    "set-cookie",
}


class EvidenceCollector:
    @staticmethod
    def sanitize_headers(headers: Dict[str, str]) -> Dict[str, str]:
        """Redacts sensitive credentials, authorization tokens, and private session cookies."""
        sanitized = {}
        for k, v in headers.items():
            k_lower = k.lower()
            if k_lower in SENSITIVE_HEADERS:
                if k_lower == "authorization" and v.lower().startswith("bearer "):
                    sanitized[k] = "Bearer [REDACTED_TOKEN]"
                elif k_lower in ("cookie", "set-cookie"):
                    # Mask cookie values, keep cookie names
                    masked = re.sub(r'(=)[^;]+', r'=\[REDACTED\]', v)
                    sanitized[k] = masked
                else:
                    sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = v
        return sanitized

    @classmethod
    def capture(
        cls,
        endpoint: str,
        method: str,
        response_status: int,
        request_headers: Optional[Dict[str, str]] = None,
        request_body: Optional[str] = None,
        response_headers: Optional[Dict[str, str]] = None,
        response_body: Optional[str] = None,
        extracted_proof: Optional[str] = None,
        max_snippet_len: int = 1500,
    ) -> HttpEvidence:
        """Constructs a sanitized HttpEvidence object with a clean response snippet."""
        req_headers = cls.sanitize_headers(request_headers or {})
        resp_headers = cls.sanitize_headers(response_headers or {})

        snippet = None
        if response_body:
            if len(response_body) > max_snippet_len:
                snippet = response_body[:max_snippet_len] + "\n...[truncated for evidence]"
            else:
                snippet = response_body

        return HttpEvidence(
            endpoint=endpoint,
            method=method.upper(),
            request_headers=req_headers,
            request_body=request_body,
            response_status=response_status,
            response_headers=resp_headers,
            response_snippet=snippet,
            extracted_token_or_proof=extracted_proof,
            timestamp=datetime.now(timezone.utc)
        )


    @staticmethod
    def generate_reproducible_curl(
        endpoint: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        data: Optional[str] = None
    ) -> str:
        """Builds a developer-reproducible curl command."""
        cmd = ["curl", "-i", "-X", method.upper(), f'"{endpoint}"']
        if headers:
            for k, v in headers.items():
                cmd.extend(["-H", f'"{k}: {v}"'])
        if data:
            cmd.extend(["-d", f"'{data}'"])
        return " ".join(cmd)

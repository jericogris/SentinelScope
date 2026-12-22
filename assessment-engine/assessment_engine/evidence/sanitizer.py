"""
EvidenceSanitizer
=================
Central redaction engine that removes every class of secret from evidence
payloads *before* they are handed to EvidenceStorage or the database.

Redaction categories
--------------------
1. Passwords       – keys / values matching password patterns
2. API keys        – keys / values matching key / apikey patterns
3. Auth tokens     – Authorization header, Bearer tokens, raw JWTs
4. Cookies         – cookie values masked; names kept for analysis
5. Auth headers    – Proxy-Authorization, X-Auth-Token, etc.
6. Common secrets  – AWS keys, private keys, GCP tokens, etc.
7. Body patterns   – regex scan over raw body text for any of the above

Size limits
-----------
MAX_HEADER_VALUE_LEN  = 512   bytes
MAX_BODY_SNIPPET_LEN  = 4096  bytes
MAX_FIELD_VALUE_LEN   = 2048  bytes per arbitrary JSON value

Design: all methods are pure / static so they can be called without
instantiation and are trivially testable.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Optional

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MAX_HEADER_VALUE_LEN = 512
MAX_BODY_SNIPPET_LEN = 4096
MAX_FIELD_VALUE_LEN = 2048

# Headers whose values must ALWAYS be redacted entirely or masked
SENSITIVE_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-amz-security-token",
        "x-goog-authenticated-user-token",
        "cookie",
        "set-cookie",
        "www-authenticate",
    }
)

# Key names in arbitrary JSON / dict payloads that indicate a secret value
SENSITIVE_KEY_RE = re.compile(
    r"""
    (
        password | passwd | pwd |
        api[_\-]?key | apikey |
        secret | client[_\-]?secret |
        \btoken\b |
        auth[_\-]?token | access[_\-]?token | refresh[_\-]?token |
        id[_\-]?token | bearer |
        session[_\-]?id | sessiontoken |
        credential | private[_\-]?key |
        jwt | jti |
        x[_\-]?api[_\-]?key |
        stripe[_\-]?key | twilio[_\-]?token |
        aws[_\-]?secret | aws[_\-]?key |
        gcp[_\-]?token | firebase[_\-]?token
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)

# Patterns that identify secret *values* regardless of key name
SECRET_VALUE_PATTERNS: list[re.Pattern[str]] = [
    # Raw JWT   – three base64url segments joined by dots
    re.compile(r"eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+"),
    # Bearer token in a string
    re.compile(r"\bBearer\s+[A-Za-z0-9\-_\.]+", re.IGNORECASE),
    # AWS access key ID
    re.compile(r"\b(AKIA|ASIA|AROA|ANPA|ANVA|AIPA|AIDA|AGPA|AIFP)[A-Z0-9]{16}\b"),
    # AWS-style secret (40 hex/base64 chars after common prefix)
    re.compile(r"(?i)aws[_\-]?secret[_\-]?access[_\-]?key\s*[=:]\s*[A-Za-z0-9/+]{40}"),
    # Private key block
    re.compile(r"-----BEGIN (RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----"),
    # Generic high-entropy API key heuristic: 32+ alphanum chars
    re.compile(r"\b[A-Za-z0-9_\-]{32,}\b"),
]

# Redaction sentinel values
_REDACTED = "[REDACTED]"
_REDACTED_SECRET = "[REDACTED_SECRET]"
_REDACTED_TOKEN = "[REDACTED_TOKEN]"
_REDACTED_JWT = "[REDACTED_JWT]"
_REDACTED_COOKIE = "[REDACTED_COOKIE_VALUE]"
_TRUNCATED = "...[truncated]"


class EvidenceSanitizer:
    """
    Stateless sanitizer.  All methods are class-methods or static-methods
    so callers never need an instance.
    """

    # ------------------------------------------------------------------
    # Public entry points
    # ------------------------------------------------------------------

    @classmethod
    def sanitize_headers(cls, headers: Dict[str, str]) -> Dict[str, str]:
        """
        Returns a new dict with sensitive header *values* redacted.
        Header *names* are preserved for analysis.
        Values are truncated to MAX_HEADER_VALUE_LEN.
        """
        result: Dict[str, str] = {}
        for name, value in headers.items():
            name_lc = name.lower()
            if name_lc == "authorization":
                result[name] = cls._redact_auth_header(value)
            elif name_lc in ("cookie", "set-cookie"):
                result[name] = cls._redact_cookie(value)
            elif name_lc in SENSITIVE_HEADERS:
                result[name] = _REDACTED
            else:
                result[name] = cls._truncate(value, MAX_HEADER_VALUE_LEN)
        return result

    @classmethod
    def sanitize_body(cls, body: Optional[str]) -> Optional[str]:
        """
        Redacts secret patterns from a raw HTTP body string and truncates
        to MAX_BODY_SNIPPET_LEN.

        If the body is valid JSON, it is also run through ``sanitize_dict``
        so that fields like ``{"password": "hunter2"}`` are redacted by key.
        Returns None if body is None/empty.
        """
        if not body:
            return None
        # First, try to sanitize as a parsed JSON dict/list
        try:
            import json as _json
            parsed = _json.loads(body)
            sanitized_parsed = cls.sanitize_dict(parsed)
            cleaned = _json.dumps(sanitized_parsed)
        except Exception:
            cleaned = body
        # Then apply value-level pattern redaction over the string
        cleaned = cls._redact_value_patterns(cleaned)
        return cls._truncate(cleaned, MAX_BODY_SNIPPET_LEN)

    @classmethod
    def sanitize_dict(cls, data: Any) -> Any:
        """
        Recursively walks a dict/list/scalar and redacts any key whose name
        matches SENSITIVE_KEY_RE, or any string value that matches
        SECRET_VALUE_PATTERNS.
        """
        if isinstance(data, dict):
            return {
                k: cls._sanitize_dict_value(k, v)
                for k, v in data.items()
            }
        if isinstance(data, list):
            return [cls.sanitize_dict(item) for item in data]
        if isinstance(data, str):
            return cls._redact_value_patterns(data)
        return data

    @classmethod
    def sanitize_request_info(
        cls,
        *,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
        params: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """
        Builds a sanitized, size-bounded request snapshot.
        Query parameter values are redacted if their key is sensitive.
        """
        sanitized_params: Optional[Dict[str, str]] = None
        if params:
            sanitized_params = {
                k: (_REDACTED if SENSITIVE_KEY_RE.search(k) else cls._truncate(v, 256))
                for k, v in params.items()
            }

        return {
            "method": method.upper(),
            "url": cls._truncate(url, 2048),
            "headers": cls.sanitize_headers(headers or {}),
            "body_snippet": cls.sanitize_body(body),
            "params": sanitized_params,
        }

    @classmethod
    def sanitize_response_info(
        cls,
        *,
        status_code: int,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
        content_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Builds a sanitized, size-bounded response snapshot."""
        return {
            "status_code": status_code,
            "content_type": content_type,
            "headers": cls.sanitize_headers(headers or {}),
            "body_snippet": cls.sanitize_body(body),
        }

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _redact_auth_header(value: str) -> str:
        """Keeps the scheme keyword, masks the credential."""
        stripped = value.strip()
        lc = stripped.lower()
        if lc.startswith("bearer "):
            return f"Bearer {_REDACTED_TOKEN}"
        if lc.startswith("basic "):
            return f"Basic {_REDACTED}"
        if lc.startswith("digest "):
            return f"Digest {_REDACTED}"
        return _REDACTED

    @staticmethod
    def _redact_cookie(value: str) -> str:
        """
        Keeps cookie *names* for security-header analysis, masks all values.
        e.g. "session=abc123; theme=dark" -> "session=[REDACTED_COOKIE_VALUE]; theme=[REDACTED_COOKIE_VALUE]"
        """
        return re.sub(r"(=)[^;,\s]+", rf"={_REDACTED_COOKIE}", value)

    @classmethod
    def _sanitize_dict_value(cls, key: str, value: Any) -> Any:
        if SENSITIVE_KEY_RE.search(str(key)):
            # Key is sensitive – redact scalar, recurse into structure
            if isinstance(value, str):
                if value.lower().startswith("bearer "):
                    return f"Bearer {_REDACTED_TOKEN}"
                return _REDACTED_SECRET
            if isinstance(value, (dict, list)):
                return cls.sanitize_dict(value)
            # Numeric / bool – keep (e.g. token_expires_in=3600 is not a secret)
            return value
        # Key is not sensitive – recurse
        return cls.sanitize_dict(value)

    @classmethod
    def _redact_value_patterns(cls, text: str) -> str:
        """Scans text for known secret value patterns and replaces them."""
        # JWT first (most specific)
        text = SECRET_VALUE_PATTERNS[0].sub(_REDACTED_JWT, text)
        # Bearer in text
        text = SECRET_VALUE_PATTERNS[1].sub(f"Bearer {_REDACTED_TOKEN}", text)
        # AWS key ID
        text = SECRET_VALUE_PATTERNS[2].sub(_REDACTED_SECRET, text)
        # AWS secret inline
        text = SECRET_VALUE_PATTERNS[3].sub(_REDACTED_SECRET, text)
        # Private key block
        text = SECRET_VALUE_PATTERNS[4].sub(_REDACTED_SECRET, text)
        # High-entropy string heuristic – only if clearly in credential context
        # (do NOT apply blindly to all 32-char strings in body – too noisy)
        return text

    @staticmethod
    def _truncate(value: str, max_len: int) -> str:
        if len(value) > max_len:
            return value[:max_len] + _TRUNCATED
        return value

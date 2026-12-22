"""
ScopeGuard: Inviolable Boundary & Authorization Enforcer
Ensures all assessment network traffic strictly targets explicitly authorized systems.
"""
from urllib.parse import urlparse
import re
from typing import List, Optional


class ScopeViolationError(Exception):
    """Raised when an assessment operation attempts to access an out-of-scope or unauthorized resource."""
    pass


class ScopeGuard:
    def __init__(
        self,
        allowed_domains: List[str],
        url_prefixes: Optional[List[str]] = None,
        excluded_paths: Optional[List[str]] = None,
        authorization_confirmed: bool = False,
        strict_mode: bool = True
    ):
        self.allowed_domains = [d.lower().strip() for d in allowed_domains if d.strip()]
        self.url_prefixes = [p.strip() for p in (url_prefixes or []) if p.strip()]
        self.excluded_paths = [p.lower().strip() for p in (excluded_paths or [
            "/logout", "/signout", "/delete-account", "/admin/wipe", "/reset-password"
        ])]
        self.authorization_confirmed = authorization_confirmed
        self.strict_mode = strict_mode

    def is_domain_in_scope(self, hostname: str) -> bool:
        """Validates if a hostname matches any authorized domain or wildcard pattern."""
        if not hostname:
            return False
        hostname = hostname.lower()

        # Check for exact localhost / IP testing if in allowed_domains
        for domain in self.allowed_domains:
            if domain == hostname:
                return True
            if domain.startswith("*."):
                suffix = domain[2:]
                if hostname == suffix or hostname.endswith("." + suffix):
                    return True
        return False

    def validate_url(self, url: str) -> bool:
        """
        Full scope check:
        1. Checks authorization flag
        2. Validates scheme (http, https)
        3. Validates domain allowlist
        4. Validates excluded paths
        5. Validates URL prefixes if defined
        """
        if self.strict_mode and not self.authorization_confirmed:
            raise ScopeViolationError("Assessment blocked: Target authorization has not been confirmed.")

        try:
            parsed = urlparse(url)
        except Exception as e:
            raise ScopeViolationError(f"Malformed URL rejected: {url}") from e

        if parsed.scheme not in ("http", "https"):
            raise ScopeViolationError(f"Invalid scheme '{parsed.scheme}': only HTTP/HTTPS are in scope.")

        hostname = parsed.hostname
        if not hostname:
            raise ScopeViolationError(f"Missing hostname in URL: {url}")

        if not self.is_domain_in_scope(hostname):
            raise ScopeViolationError(
                f"Scope Violation: Hostname '{hostname}' is not in authorized domain scope: {self.allowed_domains}"
            )

        path = parsed.path.lower() or "/"
        for excluded in self.excluded_paths:
            if excluded and path.startswith(excluded):
                raise ScopeViolationError(
                    f"Scope Violation: Path '{path}' is explicitly excluded from assessment: '{excluded}'"
                )

        if self.url_prefixes:
            matches_prefix = any(url.startswith(prefix) for prefix in self.url_prefixes)
            if not matches_prefix:
                raise ScopeViolationError(
                    f"Scope Violation: URL '{url}' does not match any allowed prefix: {self.url_prefixes}"
                )

        return True

    def safe_check(self, url: str) -> bool:
        """Non-throwing boolean check for discovery crawlers."""
        try:
            return self.validate_url(url)
        except ScopeViolationError:
            return False

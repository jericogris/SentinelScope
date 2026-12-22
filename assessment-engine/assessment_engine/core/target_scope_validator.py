"""
TargetScopeValidator: Authorized-Target Control & Pre-Assessment Gate Enforcer
Guarantees that a security assessment NEVER runs against an arbitrary, unapproved,
or out-of-scope target.

Enforces the 7 Pre-Assessment Verification Checks:
1. Target belongs to a project.
2. User has permission.
3. Target has authorization_status = APPROVED.
4. URL belongs to the configured allowlist.
5. Hostname matches the approved domain.
6. Assessment mode is allowed.
7. Environment is permitted (DEVELOPMENT, STAGING, SANDBOX; reject PRODUCTION by default).
"""
import re
from urllib.parse import urlparse
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

from shared.enums import (
    AssessmentProfile,
    EnvironmentType,
    TargetAuthorizationStatus,
    UserRole,
)


PERMITTED_ENVIRONMENTS: Set[str] = {
    EnvironmentType.DEVELOPMENT.value.upper(),
    EnvironmentType.STAGING.value.upper(),
    EnvironmentType.SANDBOX.value.upper(),
}

AUTHORIZED_USER_ROLES: Set[str] = {
    UserRole.ADMIN.value.upper(),
    UserRole.SECURITY_ANALYST.value.upper(),
}

DEFAULT_EXCLUDED_PATHS: List[str] = [
    "/logout",
    "/signout",
    "/delete-account",
    "/admin/wipe",
    "/reset-password",
]


class TargetScopeValidationError(Exception):
    """
    Raised when any of the 7 pre-assessment scope and authorization checks fail.
    Carries check number, failure rule, and descriptive security detail.
    """
    def __init__(self, check_number: int, rule: str, detail: str):
        self.check_number = check_number
        self.rule = rule
        self.detail = detail
        super().__init__(f"Check {check_number} failed [{rule}]: {detail}")


class TargetScopeValidator:
    """
    Inviolable pre-assessment verification gate.
    Must be executed before any assessment is scheduled, approved, or run.
    """

    def __init__(self, allow_production: bool = False):
        self.allow_production = allow_production

    @staticmethod
    def _get_attr(obj: Any, key: str, default: Any = None) -> Any:
        """Helper to get attribute from SQLAlchemy model, Pydantic model, or dict."""
        if isinstance(obj, dict):
            return obj.get(key, default)
        return getattr(obj, key, default)

    @classmethod
    def is_hostname_approved(cls, hostname: str, allowed_domains: List[str]) -> bool:
        """
        Validates if a hostname matches an authorized domain or wildcard pattern.
        Prevents subdomain and prefix hijacking (e.g., evil-target.com vs target.com).
        """
        if not hostname:
            return False
        hostname = hostname.lower().strip()

        for raw_domain in allowed_domains:
            if not raw_domain:
                continue
            domain = raw_domain.lower().strip()

            # Exact match
            if domain == hostname:
                return True

            # Wildcard pattern: *.domain.com
            if domain.startswith("*."):
                suffix = domain[2:]
                # Matches exact base domain or any proper subdomain
                if hostname == suffix or hostname.endswith("." + suffix):
                    return True

            # Also allow IP address exact matches if explicitly declared
            if domain == hostname:
                return True

        return False

    def validate(
        self,
        target: Any,
        user: Any,
        assessment_mode: str = AssessmentProfile.FULL_AUDIT.value,
        target_url: Optional[str] = None,
        allow_production: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """
        Executes all 7 security checks in strict sequence.
        Returns an authorization receipt upon full verification.
        Raises TargetScopeValidationError on the first check that fails.
        """
        allow_prod = self.allow_production if allow_production is None else allow_production

        # -------------------------------------------------------------
        # Check 1: Target belongs to a project.
        # -------------------------------------------------------------
        project_id = self._get_attr(target, "project_id")
        if not project_id or not str(project_id).strip():
            raise TargetScopeValidationError(
                check_number=1,
                rule="TARGET_MUST_BELONG_TO_PROJECT",
                detail="Target does not belong to any project. Security assessments require explicit project governance."
            )

        # -------------------------------------------------------------
        # Check 2: User has permission.
        # -------------------------------------------------------------
        if user is None:
            raise TargetScopeValidationError(
                check_number=2,
                rule="USER_AUTHENTICATION_REQUIRED",
                detail="Assessment cannot be launched without an authenticated user."
            )

        user_role = self._get_attr(user, "role")
        user_role_str = str(user_role).upper() if user_role else ""

        # Check role permission (ADMIN or SECURITY_ANALYST required)
        has_perm = user_role_str in AUTHORIZED_USER_ROLES

        # Also support custom permission check if available
        if hasattr(user, "has_permission"):
            try:
                from backend.app.core.permissions import Permission
                has_perm = has_perm or user.has_permission(Permission.ASSESSMENTS_START)
            except Exception:
                pass

        if not has_perm:
            user_ident = self._get_attr(user, "email", str(user))
            raise TargetScopeValidationError(
                check_number=2,
                rule="USER_PERMISSION_DENIED",
                detail=f"User '{user_ident}' with role '{user_role_str}' does not have permission to launch security assessments."
            )

        # -------------------------------------------------------------
        # Check 3: Target has authorization_status = APPROVED.
        # -------------------------------------------------------------
        auth_status = self._get_attr(target, "authorization_status")
        auth_status_str = str(auth_status).upper() if auth_status else ""
        auth_confirmed = self._get_attr(target, "authorization_confirmed", False)

        is_approved = auth_status_str in (
            TargetAuthorizationStatus.APPROVED.value,
            TargetAuthorizationStatus.AUTHORIZED.value,
        )

        if not is_approved or not auth_confirmed:
            raise TargetScopeValidationError(
                check_number=3,
                rule="TARGET_AUTHORIZATION_NOT_APPROVED",
                detail=(
                    f"Target authorization status is '{auth_status_str}' (confirmed={auth_confirmed}). "
                    f"Assessment requires authorization_status = 'APPROVED' and confirmation."
                )
            )

        # -------------------------------------------------------------
        # Check 4: URL belongs to the configured allowlist.
        # -------------------------------------------------------------
        url = target_url or self._get_attr(target, "base_url") or self._get_attr(target, "target_url")
        if not url:
            raise TargetScopeValidationError(
                check_number=4,
                rule="URL_REQUIRED",
                detail="Target URL is missing or empty."
            )

        try:
            parsed = urlparse(url)
        except Exception as e:
            raise TargetScopeValidationError(
                check_number=4,
                rule="URL_SYNTAX_INVALID",
                detail=f"Malformed URL rejected: {url}"
            ) from e

        if parsed.scheme not in ("http", "https"):
            raise TargetScopeValidationError(
                check_number=4,
                rule="URL_SCHEME_RESTRICTED",
                detail=f"Invalid scheme '{parsed.scheme}'. Only HTTP and HTTPS are permitted for security assessments."
            )

        if not parsed.hostname:
            raise TargetScopeValidationError(
                check_number=4,
                rule="URL_HOSTNAME_MISSING",
                detail=f"URL is missing a valid host name: {url}"
            )

        # Validate URL prefixes if target configured specific path prefixes
        url_prefixes = self._get_attr(target, "url_prefixes") or []
        if url_prefixes:
            matches_prefix = any(url.startswith(p.strip()) for p in url_prefixes if p.strip())
            if not matches_prefix:
                raise TargetScopeValidationError(
                    check_number=4,
                    rule="URL_PREFIX_RESTRICTED",
                    detail=f"URL '{url}' does not match any configured allowlist prefix: {url_prefixes}"
                )

        # Validate excluded paths
        excluded_paths = self._get_attr(target, "excluded_paths") or DEFAULT_EXCLUDED_PATHS
        path = parsed.path.lower() or "/"
        for ex in excluded_paths:
            ex_clean = ex.lower().strip()
            if ex_clean and path.startswith(ex_clean):
                raise TargetScopeValidationError(
                    check_number=4,
                    rule="PATH_EXCLUDED_FROM_ASSESSMENT",
                    detail=f"URL path '{path}' matches strictly excluded path '{ex}'."
                )

        # -------------------------------------------------------------
        # Check 5: Hostname matches the approved domain.
        # -------------------------------------------------------------
        allowed_domains = self._get_attr(target, "allowed_domains") or []
        if not allowed_domains:
            raise TargetScopeValidationError(
                check_number=5,
                rule="NO_APPROVED_DOMAINS_CONFIGURED",
                detail="Target has no authorized domains configured in its scope allowlist."
            )

        if not self.is_hostname_approved(parsed.hostname, allowed_domains):
            raise TargetScopeValidationError(
                check_number=5,
                rule="HOSTNAME_NOT_IN_APPROVED_DOMAINS",
                detail=(
                    f"Target hostname '{parsed.hostname}' does not match any approved domain. "
                    f"Approved domains: {allowed_domains}"
                )
            )

        # -------------------------------------------------------------
        # Check 6: Assessment mode is allowed.
        # -------------------------------------------------------------
        mode_val = (
            assessment_mode.value
            if hasattr(assessment_mode, "value")
            else str(assessment_mode).upper()
        )

        valid_modes = {p.value.upper() for p in AssessmentProfile}
        if mode_val not in valid_modes:
            raise TargetScopeValidationError(
                check_number=6,
                rule="INVALID_ASSESSMENT_MODE",
                detail=f"Assessment mode '{mode_val}' is unrecognized. Valid modes: {sorted(list(valid_modes))}."
            )

        # Check target assessment_scope constraints if defined
        assessment_scope = self._get_attr(target, "assessment_scope") or {}
        allowed_modes = assessment_scope.get("allowed_modes")
        if allowed_modes:
            allowed_modes_upper = [str(m).upper() for m in allowed_modes]
            if mode_val not in allowed_modes_upper:
                raise TargetScopeValidationError(
                    check_number=6,
                    rule="ASSESSMENT_MODE_DISALLOWED_FOR_TARGET",
                    detail=(
                        f"Assessment mode '{mode_val}' is not permitted for target scope. "
                        f"Permitted modes: {allowed_modes_upper}"
                    )
                )

        # -------------------------------------------------------------
        # Check 7: Environment is permitted.
        # -------------------------------------------------------------
        raw_env = self._get_attr(target, "environment")
        env_str = str(raw_env).upper() if raw_env else ""

        if env_str == EnvironmentType.PRODUCTION.value.upper() and not allow_prod:
            raise TargetScopeValidationError(
                check_number=7,
                rule="PRODUCTION_ENVIRONMENT_BLOCKED",
                detail="Security assessments against PRODUCTION environments are blocked by default. Explicit authorization override is required."
            )

        if env_str not in PERMITTED_ENVIRONMENTS and not (allow_prod and env_str == EnvironmentType.PRODUCTION.value.upper()):
            raise TargetScopeValidationError(
                check_number=7,
                rule="ENVIRONMENT_NOT_PERMITTED",
                detail=(
                    f"Target environment '{raw_env}' is not permitted for security testing. "
                    f"Supported environments: {sorted(list(PERMITTED_ENVIRONMENTS))}. Production is blocked by default."
                )
            )

        # All 7 checks succeeded: build immutable authorization receipt
        now = datetime.now(timezone.utc)
        target_id = str(self._get_attr(target, "id", "unknown"))
        user_id = str(self._get_attr(user, "id", "system"))
        user_email = str(self._get_attr(user, "email", "system"))

        receipt = {
            "authorized": True,
            "target_id": target_id,
            "target_name": str(self._get_attr(target, "name", "target")),
            "target_url": url,
            "project_id": str(project_id),
            "started_by": user_id,
            "user_email": user_email,
            "user_role": user_role_str,
            "environment": env_str,
            "authorization_status": auth_status_str,
            "assessment_mode": mode_val,
            "validated_at": now.isoformat(),
            "checks_verified": [
                "1. Target belongs to a project [PASSED]",
                "2. User has permission [PASSED]",
                "3. Target has authorization_status = APPROVED [PASSED]",
                "4. URL belongs to the configured allowlist [PASSED]",
                "5. Hostname matches the approved domain [PASSED]",
                "6. Assessment mode is allowed [PASSED]",
                "7. Environment is permitted [PASSED]",
            ],
        }
        return receipt

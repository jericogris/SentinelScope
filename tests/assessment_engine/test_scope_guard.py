"""
Scope Guard Unit Tests
Verifies inviolable authorization and boundary checks.
"""
import pytest
from assessment_engine.core.scope_guard import ScopeGuard, ScopeViolationError


def test_scope_guard_requires_authorization():
    guard = ScopeGuard(
        allowed_domains=["example.com"],
        authorization_confirmed=False,
        strict_mode=True
    )
    with pytest.raises(ScopeViolationError) as exc_info:
        guard.validate_url("https://example.com/api")
    assert "authorization has not been confirmed" in str(exc_info.value)


def test_scope_guard_exact_domain_match():
    guard = ScopeGuard(
        allowed_domains=["api.example.com"],
        authorization_confirmed=True
    )
    assert guard.validate_url("https://api.example.com/users") is True
    assert guard.safe_check("https://api.example.com/users") is True


def test_scope_guard_wildcard_domain_match():
    guard = ScopeGuard(
        allowed_domains=["*.example.com"],
        authorization_confirmed=True
    )
    assert guard.validate_url("https://app.example.com/dashboard") is True
    assert guard.validate_url("https://staging.app.example.com/dashboard") is True
    assert guard.validate_url("https://example.com/home") is True

    # Rejects out-of-scope domain
    with pytest.raises(ScopeViolationError):
        guard.validate_url("https://attacker-domain.com/login")


def test_scope_guard_excluded_paths():
    guard = ScopeGuard(
        allowed_domains=["example.com"],
        excluded_paths=["/logout", "/admin/wipe"],
        authorization_confirmed=True
    )
    # Allowed
    assert guard.validate_url("https://example.com/profile") is True

    # Excluded
    with pytest.raises(ScopeViolationError) as exc:
        guard.validate_url("https://example.com/logout")
    assert "explicitly excluded" in str(exc.value)

    assert guard.safe_check("https://example.com/admin/wipe") is False


def test_scope_guard_scheme_enforcement():
    guard = ScopeGuard(
        allowed_domains=["example.com"],
        authorization_confirmed=True
    )
    with pytest.raises(ScopeViolationError):
        guard.validate_url("ftp://example.com/data")
    with pytest.raises(ScopeViolationError):
        guard.validate_url("file:///etc/passwd")

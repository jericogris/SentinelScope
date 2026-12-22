"""
Unit Tests for Modular Security Rule Engine
Tests SecurityRule interface, AssessmentContext, RuleRegistry, RuleConfiguration,
and all 8 Safe/Passive Builtin Security Rules.
"""
import pytest
from datetime import datetime

from shared.enums import (
    SeverityLevel,
    FindingConfidence,
    OWASPCategory,
    FindingStatus,
    RuleStatus,
)
from assessment_engine.rules import (
    SecurityRule,
    AssessmentContext,
    RuleMetadata,
    RuleEvaluationResult,
    RuleConfiguration,
    RuleRegistry,
    MissingSecurityHeadersRule,
    WeakCookieAttributesRule,
    MissingHttpsEnforcementRule,
    HeaderInformationDisclosureRule,
    InsecureCorsConfigurationRule,
    MissingCsrfProtectionRule,
    ClientSideConfigExposureRule,
    SensitiveDataInResponseRule,
    ALL_BUILTIN_RULES,
)
from assessment_engine.discovery.models import (
    DiscoveryResult,
    DiscoveredForm,
    DiscoveredInputField,
    DiscoveredCookie,
    DiscoveredResource,
)


# ---------------------------------------------------------------------------
# 1. Base SecurityRule & AssessmentContext Contract Tests
# ---------------------------------------------------------------------------

def test_rule_base_interface_and_metadata():
    """Verifies SecurityRule common interface, attributes, and metadata generation."""
    rule = MissingSecurityHeadersRule()
    assert rule.rule_id == "RULE-SEC-001"
    assert rule.name == "Missing Security Headers"
    assert rule.category == "Security Misconfiguration"
    assert rule.owasp_category == OWASPCategory.A05_SECURITY_MISCONFIGURATION
    assert rule.severity == SeverityLevel.LOW
    assert rule.confidence == FindingConfidence.HIGH
    assert "http_responses" in rule.prerequisites
    assert len(rule.remediation) > 0
    assert len(rule.evidence_requirements) > 0

    meta = rule.get_metadata()
    assert isinstance(meta, RuleMetadata)
    assert meta.rule_id == "RULE-SEC-001"
    assert meta.is_passive is True


def test_rule_fails_never_automatically_confirm_findings():
    """
    CRITICAL REQUIREMENT:
    A finding must NOT automatically be considered confirmed merely because a rule returned FAIL.
    Every produced candidate finding must have status = POTENTIAL_WEAKNESS.
    """
    rule = MissingSecurityHeadersRule()
    context = AssessmentContext(
        target={"base_url": "https://target.local"},
        http_responses={
            "https://target.local": {
                "status_code": 200,
                "headers": {"content-type": "text/html"},  # Missing all security headers
                "body": "<html><body>Hello</body></html>"
            }
        }
    )

    result = rule.evaluate(context)
    assert result.status == RuleStatus.FAIL
    assert len(result.findings) > 0

    # Ensure none are confirmed
    for finding in result.findings:
        assert finding.status == FindingStatus.POTENTIAL_WEAKNESS
        assert finding.status != FindingStatus.CONFIRMED_FINDING


def test_rule_prerequisite_handling():
    """Verifies that missing prerequisites cause the rule to return NOT_APPLICABLE."""
    rule = WeakCookieAttributesRule()
    # Context with no cookies
    context = AssessmentContext(target={"base_url": "https://target.local"})
    result = rule.evaluate(context)
    assert result.status == RuleStatus.NOT_APPLICABLE
    assert "prerequisite" in result.message.lower() or "no cookies" in result.message.lower()


def test_rule_error_isolation():
    """Verifies that unhandled rule exceptions yield RuleStatus.ERROR without crashing."""
    class CrashingRule(SecurityRule):
        rule_id = "RULE-CRASH-001"
        name = "Crashing Rule"
        description = "Simulates an unhandled exception."
        category = "Testing"
        owasp_category = OWASPCategory.A05_SECURITY_MISCONFIGURATION
        severity = SeverityLevel.LOW
        confidence = FindingConfidence.LOW

        def check(self, context: AssessmentContext) -> RuleEvaluationResult:
            raise RuntimeError("Unexpected failure during regex compilation")

    crashing_rule = CrashingRule()
    context = AssessmentContext(target={"base_url": "https://target.local"})
    result = crashing_rule.evaluate(context)

    assert result.status == RuleStatus.ERROR
    assert "Unexpected failure" in result.message
    assert result.error_detail is not None


# ---------------------------------------------------------------------------
# 2. Rule 1: Missing Security Headers Tests
# ---------------------------------------------------------------------------

def test_missing_security_headers_rule_fail():
    rule = MissingSecurityHeadersRule()
    context = AssessmentContext(
        target={"base_url": "https://app.example.com"},
        http_responses={
            "https://app.example.com": {
                "status_code": 200,
                "headers": {
                    "content-type": "text/html",
                    "server": "nginx"
                    # Missing HSTS, CSP, X-Frame-Options, X-Content-Type-Options
                }
            }
        }
    )
    res = rule.evaluate(context)
    assert res.status == RuleStatus.FAIL
    missing = res.evidence["missing_headers"]
    assert "strict-transport-security" in missing
    assert "content-security-policy" in missing
    assert "x-frame-options" in missing


def test_missing_security_headers_rule_pass():
    rule = MissingSecurityHeadersRule()
    context = AssessmentContext(
        target={"base_url": "https://app.example.com"},
        http_responses={
            "https://app.example.com": {
                "status_code": 200,
                "headers": {
                    "strict-transport-security": "max-age=31536000; includeSubDomains",
                    "content-security-policy": "default-src 'self'",
                    "x-frame-options": "DENY",
                    "x-content-type-options": "nosniff",
                    "referrer-policy": "strict-origin-when-cross-origin",
                }
            }
        }
    )
    res = rule.evaluate(context)
    assert res.status == RuleStatus.PASS
    assert len(res.findings) == 0


# ---------------------------------------------------------------------------
# 3. Rule 2: Weak Cookie Security Attributes Tests
# ---------------------------------------------------------------------------

def test_weak_cookie_attributes_rule_fail():
    rule = WeakCookieAttributesRule()
    discovery = DiscoveryResult(base_url="https://app.example.com")
    discovery.add_cookie(
        DiscoveredCookie(
            name="auth_session",
            value_preview="xyz***",
            secure=False,      # Missing Secure on HTTPS
            httponly=False,    # Missing HttpOnly on session cookie
            samesite=None,     # Missing SameSite
            is_session=True
        )
    )
    context = AssessmentContext(
        target={"base_url": "https://app.example.com"},
        discovery_result=discovery
    )
    res = rule.evaluate(context)
    assert res.status == RuleStatus.FAIL
    assert len(res.findings) == 1
    assert res.findings[0].severity == SeverityLevel.HIGH  # Session cookie without HttpOnly is HIGH


def test_weak_cookie_attributes_rule_pass():
    rule = WeakCookieAttributesRule()
    discovery = DiscoveryResult(base_url="https://app.example.com")
    discovery.add_cookie(
        DiscoveredCookie(
            name="session_token",
            value_preview="xyz***",
            secure=True,
            httponly=True,
            samesite="Strict",
            is_session=True
        )
    )
    context = AssessmentContext(
        target={"base_url": "https://app.example.com"},
        discovery_result=discovery
    )
    res = rule.evaluate(context)
    assert res.status == RuleStatus.PASS


# ---------------------------------------------------------------------------
# 4. Rule 3: Missing HTTPS Enforcement Tests
# ---------------------------------------------------------------------------

def test_missing_https_enforcement_rule_fail_plaintext():
    rule = MissingHttpsEnforcementRule()
    context = AssessmentContext(
        target={"base_url": "http://insecure.internal"}
    )
    res = rule.evaluate(context)
    assert res.status == RuleStatus.FAIL
    assert res.findings[0].severity == SeverityLevel.HIGH
    assert "plaintext scheme" in res.message


def test_missing_https_enforcement_rule_pass():
    rule = MissingHttpsEnforcementRule()
    context = AssessmentContext(
        target={"base_url": "https://secure.internal"},
        http_responses={
            "https://secure.internal": {
                "headers": {"strict-transport-security": "max-age=63072000; includeSubDomains"}
            }
        }
    )
    res = rule.evaluate(context)
    assert res.status == RuleStatus.PASS


# ---------------------------------------------------------------------------
# 5. Rule 4: Information Disclosure Through Headers Tests
# ---------------------------------------------------------------------------

def test_header_information_disclosure_rule_fail():
    rule = HeaderInformationDisclosureRule()
    context = AssessmentContext(
        target={"base_url": "https://app.example.com"},
        http_responses={
            "https://app.example.com": {
                "headers": {
                    "server": "Apache/2.4.41 (Ubuntu)",
                    "x-powered-by": "PHP/7.4.3",
                    "x-aspnet-version": "4.0.30319"
                }
            }
        }
    )
    res = rule.evaluate(context)
    assert res.status == RuleStatus.FAIL
    assert len(res.findings) >= 2


def test_header_information_disclosure_rule_pass():
    rule = HeaderInformationDisclosureRule()
    context = AssessmentContext(
        target={"base_url": "https://app.example.com"},
        http_responses={
            "https://app.example.com": {
                "headers": {
                    "content-type": "text/html",
                    "cache-control": "no-store"
                }
            }
        }
    )
    res = rule.evaluate(context)
    assert res.status == RuleStatus.PASS


# ---------------------------------------------------------------------------
# 6. Rule 5: Insecure CORS Configuration Tests
# ---------------------------------------------------------------------------

def test_insecure_cors_rule_fail_wildcard_with_credentials():
    rule = InsecureCorsConfigurationRule()
    context = AssessmentContext(
        target={"base_url": "https://api.example.com/api/v1/user"},
        http_responses={
            "https://api.example.com/api/v1/user": {
                "headers": {
                    "access-control-allow-origin": "*",
                    "access-control-allow-credentials": "true"
                }
            }
        }
    )
    res = rule.evaluate(context)
    assert res.status == RuleStatus.FAIL
    assert "credentials: true" in res.findings[0].description.lower() or "credentials" in res.message.lower()


def test_insecure_cors_rule_pass():
    rule = InsecureCorsConfigurationRule()
    context = AssessmentContext(
        target={"base_url": "https://api.example.com"},
        http_responses={
            "https://api.example.com": {
                "headers": {
                    "access-control-allow-origin": "https://trusted-partner.com",
                    "access-control-allow-credentials": "true"
                }
            }
        }
    )
    res = rule.evaluate(context)
    assert res.status == RuleStatus.PASS


# ---------------------------------------------------------------------------
# 7. Rule 6: Missing CSRF Protection Tests
# ---------------------------------------------------------------------------

def test_missing_csrf_protection_rule_fail():
    rule = MissingCsrfProtectionRule()
    discovery = DiscoveryResult(base_url="https://app.example.com")
    discovery.add_form(
        DiscoveredForm(
            action="https://app.example.com/transfer-funds",
            method="POST",
            inputs=[
                DiscoveredInputField(name="recipient", field_type="text"),
                DiscoveredInputField(name="amount", field_type="text"),
            ],
            has_csrf_token=False,
            is_auth_related=False,
        )
    )
    context = AssessmentContext(
        target={"base_url": "https://app.example.com"},
        discovery_result=discovery
    )
    res = rule.evaluate(context)
    assert res.status == RuleStatus.FAIL
    assert len(res.findings) == 1
    assert "anti-csrf" in res.findings[0].title.lower()


def test_missing_csrf_protection_rule_pass():
    rule = MissingCsrfProtectionRule()
    discovery = DiscoveryResult(base_url="https://app.example.com")
    discovery.add_form(
        DiscoveredForm(
            action="https://app.example.com/profile/update",
            method="POST",
            inputs=[
                DiscoveredInputField(name="email", field_type="email"),
                DiscoveredInputField(name="csrf_token", field_type="hidden", value="token123"),
            ],
            has_csrf_token=True,
        )
    )
    context = AssessmentContext(
        target={"base_url": "https://app.example.com"},
        discovery_result=discovery
    )
    res = rule.evaluate(context)
    assert res.status == RuleStatus.PASS


# ---------------------------------------------------------------------------
# 8. Rule 7: Unsafe Client-Side Configuration Exposure Tests
# ---------------------------------------------------------------------------

def test_client_side_config_exposure_rule_fail():
    rule = ClientSideConfigExposureRule()
    leaked_script = """
    // Frontend bundle
    const AWS_CONFIG = {
        accessKeyId: "AKIAIOSFODNN7EXAMPLE",
        region: "us-east-1"
    };
    window.__DEBUG__ = true;
    """
    context = AssessmentContext(
        target={"base_url": "https://app.example.com"},
        http_responses={
            "https://app.example.com/static/app.js": {
                "body": leaked_script
            }
        }
    )
    res = rule.evaluate(context)
    assert res.status == RuleStatus.FAIL
    leak_types = [f.title for f in res.findings]
    assert any("AWS" in t for t in leak_types)
    assert any("Debug" in t for t in leak_types)


def test_client_side_config_exposure_rule_pass():
    rule = ClientSideConfigExposureRule()
    clean_script = """
    function greet() {
        console.log("Welcome to SentinelScope");
    }
    """
    context = AssessmentContext(
        target={"base_url": "https://app.example.com"},
        http_responses={
            "https://app.example.com/static/app.js": {
                "body": clean_script
            }
        }
    )
    res = rule.evaluate(context)
    assert res.status == RuleStatus.PASS


# ---------------------------------------------------------------------------
# 9. Rule 8: Sensitive Data in Responses Tests
# ---------------------------------------------------------------------------

def test_sensitive_data_in_response_rule_fail():
    rule = SensitiveDataInResponseRule()
    stack_trace_html = """
    <html>
        <h1>Internal Server Error</h1>
        <pre>
            Traceback (most recent call last):
              File "/app/server.py", line 42, in handle_request
                cursor.execute("SELECT * FROM users WHERE id = " + user_id)
            psycopg2.errors.SyntaxError: syntax error at or near "="
            DATABASE_URL=postgres://admin:supersecret@10.0.4.15:5432/production_db
        </pre>
    </html>
    """
    context = AssessmentContext(
        target={"base_url": "https://app.example.com/api/users"},
        http_responses={
            "https://app.example.com/api/users": {
                "body": stack_trace_html
            }
        }
    )
    res = rule.evaluate(context)
    assert res.status == RuleStatus.FAIL
    assert len(res.findings) >= 2
    titles = [f.title for f in res.findings]
    assert any("Stack Trace" in t for t in titles)
    assert any("Database Error" in t for t in titles)
    assert any("Environment Variable" in t for t in titles)


def test_sensitive_data_in_response_rule_pass():
    rule = SensitiveDataInResponseRule()
    clean_html = "<html><body><h1>Page Not Found</h1><p>The requested URL was not found.</p></body></html>"
    context = AssessmentContext(
        target={"base_url": "https://app.example.com/404"},
        http_responses={
            "https://app.example.com/404": {
                "body": clean_html
            }
        }
    )
    res = rule.evaluate(context)
    assert res.status == RuleStatus.PASS


# ---------------------------------------------------------------------------
# 10. RuleRegistry & RuleConfiguration Tests
# ---------------------------------------------------------------------------

def test_rule_registry_default_and_filtering():
    """Verifies that RuleRegistry loads all 8 builtin rules and allows filtering."""
    registry = RuleRegistry.create_default()
    all_rules = registry.get_all_rules()
    assert len(all_rules) == 8

    # Lookup by ID
    r1 = registry.get_rule("RULE-SEC-001")
    assert r1 is not None
    assert r1.name == "Missing Security Headers"

    # Filter by Category
    misconfig_rules = registry.filter_by_category("Security Misconfiguration")
    assert len(misconfig_rules) >= 3

    # Filter by OWASP
    access_control_rules = registry.filter_by_owasp(OWASPCategory.A01_BROKEN_ACCESS_CONTROL)
    assert len(access_control_rules) >= 1

    # Filter by Severity
    high_rules = registry.filter_by_severity(SeverityLevel.HIGH)
    assert len(high_rules) >= 3


def test_rule_registry_enable_disable_and_severity_overrides():
    """Verifies RuleConfiguration overrides (enabling, disabling, custom severity)."""
    registry = RuleRegistry.create_default()

    # Disable RULE-SEC-001, override RULE-SEC-004 severity to HIGH
    config = RuleConfiguration(
        disabled_rules=["RULE-SEC-001"],
        severity_overrides={"RULE-SEC-004": SeverityLevel.HIGH}
    )

    enabled_rules = registry.get_enabled_rules(config)
    assert len(enabled_rules) == 7
    assert "RULE-SEC-001" not in [r.rule_id for r in enabled_rules]

    # Execute with config
    context = AssessmentContext(
        target={"base_url": "https://app.example.com"},
        http_responses={
            "https://app.example.com": {
                "headers": {"server": "Apache/2.4.41"},
                "body": "<html>Safe</html>"
            }
        }
    )
    results = registry.execute_all(context, config=config)
    r4_res = next(r for r in results if r.rule_id == "RULE-SEC-004")
    assert r4_res.severity == SeverityLevel.HIGH  # Overridden from LOW to HIGH


def test_rule_registry_batch_execution_and_summary():
    """Verifies batch execution of all 8 rules against an AssessmentContext."""
    registry = RuleRegistry.create_default()
    context = AssessmentContext(
        target={"base_url": "https://secure.example.com"},
        http_responses={
            "https://secure.example.com": {
                "status_code": 200,
                "headers": {
                    "strict-transport-security": "max-age=31536000",
                    "content-security-policy": "default-src 'self'",
                    "x-frame-options": "DENY",
                    "x-content-type-options": "nosniff",
                    "referrer-policy": "no-referrer",
                },
                "body": "<html><body>Secure Page</body></html>"
            }
        }
    )

    results = registry.execute_all(context)
    assert len(results) == 8

    statuses = [r.status for r in results]
    assert RuleStatus.PASS in statuses
    # Rules requiring cookies or forms should return NOT_APPLICABLE because none are in context
    assert RuleStatus.NOT_APPLICABLE in statuses
    assert RuleStatus.ERROR not in statuses

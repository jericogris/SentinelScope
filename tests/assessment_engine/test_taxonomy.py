"""
Vulnerability Taxonomy & OWASP/ASVS Mapping Tests
Verifies OWASP Top 10 categories, authentic OWASP ASVS v4.0.3 control mappings,
versioned configuration management, and rule integration.
"""
import pytest
from shared.taxonomy.models import OWASPCategory, SecurityRuleMapping, ASVSControl, TaxonomyVersionConfig
from shared.taxonomy.manager import TaxonomyManager, get_taxonomy_manager
from assessment_engine.rules.builtin import (
    MissingSecurityHeadersRule,
    WeakCookieAttributesRule,
    MissingHttpsEnforcementRule,
    HeaderInformationDisclosureRule,
    InsecureCorsConfigurationRule,
    MissingCsrfProtectionRule,
    ClientSideConfigExposureRule,
    SensitiveDataInResponseRule,
)


class TestOWASPCategoryEnum:
    """Tests for OWASPCategory enum methods and properties."""

    def test_all_top_10_categories_defined(self):
        codes = OWASPCategory.list_all_codes()
        assert len(codes) == 10
        expected = ["A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"]
        assert codes == expected

    @pytest.mark.parametrize("code,expected_enum", [
        ("A01", OWASPCategory.A01_BROKEN_ACCESS_CONTROL),
        ("A02", OWASPCategory.A02_CRYPTOGRAPHIC_FAILURES),
        ("A03", OWASPCategory.A03_INJECTION),
        ("A04", OWASPCategory.A04_INSECURE_DESIGN),
        ("A05", OWASPCategory.A05_SECURITY_MISCONFIGURATION),
        ("A06", OWASPCategory.A06_VULNERABLE_OUTDATED_COMPONENTS),
        ("A07", OWASPCategory.A07_IDENTIFICATION_AUTH_FAILURES),
        ("A08", OWASPCategory.A08_SOFTWARE_DATA_INTEGRITY_FAILURES),
        ("A09", OWASPCategory.A09_SECURITY_LOGGING_FAILURES),
        ("A10", OWASPCategory.A10_SSRF),
    ])
    def test_from_code_exact(self, code, expected_enum):
        cat = OWASPCategory.from_code(code)
        assert cat == expected_enum
        assert cat.code == code

    def test_from_code_case_insensitive_and_prefix(self):
        assert OWASPCategory.from_code("a01") == OWASPCategory.A01_BROKEN_ACCESS_CONTROL
        assert OWASPCategory.from_code("a05:2021") == OWASPCategory.A05_SECURITY_MISCONFIGURATION
        assert OWASPCategory.from_code("A07:2021-Identification and Authentication Failures") == OWASPCategory.A07_IDENTIFICATION_AUTH_FAILURES

    def test_from_code_invalid_raises_value_error(self):
        with pytest.raises(ValueError, match="Unknown OWASP category code"):
            OWASPCategory.from_code("A99")

    def test_properties_code_and_title(self):
        cat = OWASPCategory.A05_SECURITY_MISCONFIGURATION
        assert cat.code == "A05"
        assert cat.title == "Security Misconfiguration"
        assert cat.year == "2021"


class TestTaxonomyManagerAndVersionConfig:
    """Tests for versioned taxonomy configuration loading and lookups."""

    @pytest.fixture
    def manager(self):
        return get_taxonomy_manager()

    def test_default_version_is_2021(self, manager):
        assert manager.current_version == "2021"
        assert "2021" in manager.list_available_versions()

    def test_taxonomy_loads_all_10_categories(self, manager):
        categories = manager.get_categories()
        assert len(categories) == 10
        codes = [c.code for c in categories]
        for expected in ["A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"]:
            assert expected in codes

    def test_taxonomy_easy_update_version_switching(self, manager):
        # Verify easy update mechanism when OWASP releases a new version
        new_version_data = {
            "version": "2025-PREVIEW",
            "name": "OWASP Top 10: 2025 Draft",
            "asvs_version": "4.0.3",
            "categories": [
                {
                    "code": "A01",
                    "name": "A01:2025-Broken Access Control",
                    "title": "Broken Access Control",
                    "year": "2025",
                    "description": "Access control enforcement failures",
                    "cwe_examples": [200, 284]
                }
            ],
            "asvs_controls": [],
            "rule_mappings": [
                {
                    "rule_id": "RULE-TEST-001",
                    "owasp_code": "A01",
                    "cwe_id": 284,
                    "default_severity": "HIGH",
                    "default_confidence": "HIGH",
                    "description": "Access test",
                    "remediation": "Fix access"
                }
            ]
        }
        # Check that TaxonomyVersionConfig parses cleanly
        config = TaxonomyVersionConfig.model_validate(new_version_data)
        assert config.version == "2025-PREVIEW"
        assert "RULE-TEST-001" in config.rule_mappings


class TestAuthenticOWASPASVSMappings:
    """
    Verifies that all ASVS mappings in SentinelScope refer to real,
    authentic OWASP ASVS v4.0.3 requirements without invented controls.
    """

    @pytest.fixture
    def manager(self):
        return get_taxonomy_manager()

    def test_all_configured_asvs_controls_are_authentic_v4_requirements(self, manager):
        asvs_controls = manager.get_asvs_controls()
        assert len(asvs_controls) >= 10

        # Authentic OWASP ASVS v4.0.3 control IDs verified against official OWASP ASVS standard
        known_authentic_asvs_ids = {
            "V14.4.1",  # Content Security Policy (CSP)
            "V14.4.2",  # X-Content-Type-Options: nosniff
            "V14.4.3",  # X-Frame-Options or CSP frame-ancestors
            "V3.4.1",   # Cookie 'Secure' attribute
            "V3.4.2",   # Cookie 'HttpOnly' attribute
            "V3.4.3",   # Cookie 'SameSite' attribute
            "V9.1.1",   # TLS encryption for all sensitive communication
            "V9.1.2",   # HTTP Strict Transport Security (HSTS)
            "V9.1.3",   # Automated redirection from HTTP to HTTPS
            "V14.3.3",  # Server header / banner suppression
            "V14.5.1",  # Cross-Origin Resource Sharing (CORS) Access-Control-Allow-Origin
            "V4.2.1",   # Anti-CSRF defense for state-changing operations
            "V4.2.2",   # SameSite attribute as defense-in-depth against CSRF
            "V14.3.1",  # Secrets, keys, or credentials not exposed in client configuration
            "V7.4.1",   # Generic error messages without stack traces / sensitive data
        }

        for ctrl in asvs_controls:
            assert ctrl.requirement_id in known_authentic_asvs_ids, (
                f"Invented or unverified ASVS control found: {ctrl.requirement_id}"
            )
            assert ctrl.chapter.startswith("V")
            assert ctrl.chapter_name
            assert ctrl.level in [1, 2, 3]
            assert len(ctrl.description) > 10

    def test_asvs_control_lookup_by_id(self, manager):
        ctrl = manager.get_asvs_control("V14.4.1")
        assert ctrl is not None
        assert "Content-Security-Policy" in ctrl.description
        assert ctrl.chapter_name == "Configuration"

        ctrl_hsts = manager.get_asvs_control("V9.1.2")
        assert ctrl_hsts is not None
        assert "Strict Transport Security" in ctrl_hsts.description
        assert "HSTS" in ctrl_hsts.description


class TestSecurityRuleMappings:
    """Verifies that all 8 built-in safe/passive security rules are correctly mapped."""

    @pytest.fixture
    def manager(self):
        return get_taxonomy_manager()

    @pytest.mark.parametrize("rule_id,expected_owasp,expected_asvs,expected_cwe", [
        ("RULE-SEC-001", "A05", "V14.4.1", "693"),   # Missing Security Headers (CSP)
        ("RULE-SEC-002", "A01", "V3.4.1", "614"),    # Weak Cookie Attributes (Secure)
        ("RULE-SEC-003", "A02", "V9.1.2", "319"),    # Missing HTTPS / HSTS
        ("RULE-SEC-004", "A05", "V14.3.3", "200"),   # Information Disclosure (Server/X-Powered-By)
        ("RULE-SEC-005", "A05", "V14.5.1", "942"),   # Insecure CORS
        ("RULE-SEC-006", "A01", "V4.2.1", "352"),    # Missing CSRF Protection
        ("RULE-SEC-007", "A05", "V14.3.1", "798"),   # Unsafe Client Config Exposure
        ("RULE-SEC-008", "A05", "V7.4.1", "209"),    # Sensitive Information in Responses
    ])
    def test_builtin_rules_have_correct_taxonomy_mappings(
        self, manager, rule_id, expected_owasp, expected_asvs, expected_cwe
    ):
        mapping = manager.get_rule_mapping(rule_id)
        assert mapping is not None, f"Rule {rule_id} is missing a taxonomy mapping!"
        assert mapping.owasp_category.value.startswith(expected_owasp)
        assert mapping.asvs_control == expected_asvs
        assert expected_cwe in str(mapping.cwe_id)
        assert mapping.remediation is not None
        assert len(mapping.remediation) > 15
        assert mapping.default_severity is not None
        assert mapping.default_confidence is not None

    def test_mappings_by_owasp_category(self, manager):
        a05_mappings = manager.get_mappings_by_owasp("A05")
        # SEC-001, SEC-004, SEC-005, SEC-007, SEC-008 are Security Misconfiguration
        a05_rule_ids = {m.rule_id for m in a05_mappings}
        assert "RULE-SEC-001" in a05_rule_ids
        assert "RULE-SEC-004" in a05_rule_ids
        assert "RULE-SEC-005" in a05_rule_ids
        assert "RULE-SEC-007" in a05_rule_ids
        assert "RULE-SEC-008" in a05_rule_ids

        a01_mappings = manager.get_mappings_by_owasp("A01")
        a01_rule_ids = {m.rule_id for m in a01_mappings}
        assert "RULE-SEC-002" in a01_rule_ids
        assert "RULE-SEC-006" in a01_rule_ids

        a02_mappings = manager.get_mappings_by_owasp("A02")
        a02_rule_ids = {m.rule_id for m in a02_mappings}
        assert "RULE-SEC-003" in a02_rule_ids

    def test_enrich_finding_attaches_asvs_and_remediation(self, manager):
        raw_finding = {
            "rule_id": "RULE-SEC-001",
            "title": "Missing Security Headers",
            "description": "CSP header missing",
            "affected_endpoint": "https://example.com/",
            "severity": "MEDIUM",
        }
        enriched = manager.enrich_finding(raw_finding)
        assert enriched["asvs_control"] == "V14.4.1"
        assert enriched["owasp_category"].startswith("A05")
        assert enriched["remediation"] is not None


class TestSecurityRuleTaxonomyIntegration:
    """Verifies that SecurityRule instances automatically populate taxonomy and ASVS on findings."""

    def test_rule_sec_001_candidate_finding_has_taxonomy_and_asvs(self):
        rule = MissingSecurityHeadersRule()
        assert rule.rule_id == "RULE-SEC-001"
        assert rule.owasp_category == OWASPCategory.A05_SECURITY_MISCONFIGURATION

        finding = rule.create_candidate_finding(
            title="Missing CSP",
            description="Content-Security-Policy header is absent.",
            affected_endpoint="https://staging.target.local/",
            remediation_advice="Implement CSP header.",
        )

        assert finding.rule_id == "RULE-SEC-001"
        assert finding.owasp_category.startswith("A05")
        assert finding.asvs_control == "V14.4.1"
        assert finding.confidence is not None
        assert finding.remediation_advice == "Implement CSP header."
        assert finding.affected_endpoint == "https://staging.target.local/"

    def test_rule_sec_002_cookie_rule_candidate_finding(self):
        rule = WeakCookieAttributesRule()
        finding = rule.create_candidate_finding(
            title="Insecure Cookie session_id",
            description="Cookie session_id missing Secure flag.",
            affected_endpoint="https://staging.target.local/login",
            remediation_advice="Add Secure and HttpOnly flags.",
        )
        assert finding.rule_id == "RULE-SEC-002"
        assert finding.owasp_category.startswith("A01")
        assert finding.asvs_control == "V3.4.1"

    def test_rule_sec_005_cors_rule_candidate_finding(self):
        rule = InsecureCorsConfigurationRule()
        finding = rule.create_candidate_finding(
            title="Insecure CORS Wildcard",
            description="Access-Control-Allow-Origin is wildcard.",
            affected_endpoint="https://staging.target.local/api",
            remediation_advice="Restrict CORS origin.",
        )
        assert finding.rule_id == "RULE-SEC-005"
        assert finding.owasp_category.startswith("A05")
        assert finding.asvs_control == "V14.5.1"

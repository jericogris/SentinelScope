"""
Security Rule Engine Data Models
Defines AssessmentContext, RuleMetadata, RuleEvaluationResult, and RuleConfiguration.
"""
from typing import List, Dict, Any, Optional, Union
from datetime import datetime, timezone
from urllib.parse import urlparse
from pydantic import BaseModel, Field, ConfigDict

from shared.enums import (
    SeverityLevel,
    FindingConfidence,
    OWASPCategory,
    FindingStatus,
    RuleStatus,
)
from shared.models import HttpEvidence
from assessment_engine.core.base_analyzer import CandidateFinding
from assessment_engine.discovery.models import (
    DiscoveryResult,
    DiscoveredEndpoint,
    DiscoveredForm,
    DiscoveredCookie,
    DiscoveredResource,
    AuthBoundary,
)
from assessment_engine.core.scope_guard import ScopeGuard


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class RuleMetadata(BaseModel):
    """Declarative metadata for a security rule."""
    rule_id: str
    name: str
    description: str
    category: str
    owasp_category: OWASPCategory
    severity: SeverityLevel
    confidence: FindingConfidence
    prerequisites: List[str] = Field(default_factory=list)
    remediation: str = ""
    evidence_requirements: List[str] = Field(default_factory=list)
    is_passive: bool = True
    enabled_by_default: bool = True


class RuleEvaluationResult(BaseModel):
    """
    Result returned by every SecurityRule check.
    Strictly yields PASS, FAIL, NOT_APPLICABLE, or ERROR.
    """
    model_config = ConfigDict(arbitrary_types_allowed=True)

    rule_id: str
    rule_name: str
    status: RuleStatus  # PASS, FAIL, NOT_APPLICABLE, ERROR
    message: str
    severity: SeverityLevel
    confidence: FindingConfidence
    owasp_category: OWASPCategory
    findings: List[CandidateFinding] = Field(default_factory=list)
    evidence: Optional[Dict[str, Any]] = None
    error_detail: Optional[str] = None
    execution_time_ms: float = 0.0
    evaluated_at: datetime = Field(default_factory=utcnow)


class AssessmentContext(BaseModel):
    """
    Context provided to each SecurityRule during assessment evaluation.
    Contains:
    - target: target metadata or model
    - discovered_endpoints: list of discovered endpoints
    - http_responses: cached responses and headers
    - browser_information: DOM, rendered state, client scripts
    - authentication_context: boundaries, auth forms, session states
    - configuration: rule-level configuration and overrides
    - scope: ScopeGuard boundary enforcer
    """
    model_config = ConfigDict(arbitrary_types_allowed=True)

    target: Dict[str, Any] = Field(default_factory=dict)
    discovered_endpoints: List[DiscoveredEndpoint] = Field(default_factory=list)
    discovery_result: Optional[DiscoveryResult] = None
    http_responses: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    browser_information: Dict[str, Any] = Field(default_factory=dict)
    authentication_context: Dict[str, Any] = Field(default_factory=dict)
    configuration: Dict[str, Any] = Field(default_factory=dict)
    scope: Optional[ScopeGuard] = None

    @property
    def target_url(self) -> str:
        """Returns the primary target base URL."""
        if isinstance(self.target, dict):
            return self.target.get("base_url") or self.target.get("target_url") or ""
        return getattr(self.target, "base_url", None) or getattr(self.target, "target_url", "")

    def is_https(self) -> bool:
        """Checks if target operates on HTTPS."""
        return self.target_url.lower().startswith("https://")

    def get_response(self, url: str) -> Optional[Dict[str, Any]]:
        """Retrieves cached HTTP response for a specific URL."""
        clean_url = url.split("#")[0]
        if clean_url in self.http_responses:
            return self.http_responses[clean_url]
        # Try matching path or normalized URL
        for recorded_url, resp in self.http_responses.items():
            if recorded_url.split("#")[0] == clean_url:
                return resp
        return None

    def get_base_response(self) -> Optional[Dict[str, Any]]:
        """Retrieves the HTTP response for the target base URL."""
        return self.get_response(self.target_url)

    def get_all_headers(self) -> Dict[str, str]:
        """Returns normalized lowercase response headers from the base response."""
        base_resp = self.get_base_response()
        if base_resp and "headers" in base_resp:
            return {k.lower(): str(v) for k, v in base_resp["headers"].items()}
        if self.discovery_result and self.discovery_result.security_headers:
            return {k.lower(): str(v) for k, v in self.discovery_result.security_headers.items() if v is not None}
        return {}

    def get_cookies(self) -> List[DiscoveredCookie]:
        """Returns discovered cookies from discovery result or HTTP responses."""
        if self.discovery_result and self.discovery_result.cookies:
            return self.discovery_result.cookies
        return []

    def get_forms(self) -> List[DiscoveredForm]:
        """Returns discovered forms from discovery result."""
        if self.discovery_result and self.discovery_result.forms:
            return self.discovery_result.forms
        return []

    def get_client_resources(self) -> List[DiscoveredResource]:
        """Returns client-side resources from discovery result."""
        if self.discovery_result and self.discovery_result.client_resources:
            return self.discovery_result.client_resources
        return []

    def get_auth_boundaries(self) -> List[AuthBoundary]:
        """Returns authentication boundaries identified during discovery."""
        if self.discovery_result and self.discovery_result.auth_boundaries:
            return self.discovery_result.auth_boundaries
        return []


class RuleConfiguration(BaseModel):
    """
    Configuration options controlling rule execution, enabling/disabling,
    and severity/confidence overrides.
    """
    enabled_rules: Optional[List[str]] = None  # None = all rules enabled by default
    disabled_rules: List[str] = Field(default_factory=list)
    severity_overrides: Dict[str, SeverityLevel] = Field(default_factory=dict)
    confidence_overrides: Dict[str, FindingConfidence] = Field(default_factory=dict)
    rule_options: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    fail_on_error: bool = False

    def is_rule_enabled(self, rule_id: str, default_enabled: bool = True) -> bool:
        """Determines whether a given rule is enabled."""
        if rule_id in self.disabled_rules:
            return False
        if self.enabled_rules is not None:
            return rule_id in self.enabled_rules
        return default_enabled

    def get_severity(self, rule_id: str, default_severity: SeverityLevel) -> SeverityLevel:
        """Retrieves configured severity or default."""
        return self.severity_overrides.get(rule_id, default_severity)

    def get_confidence(self, rule_id: str, default_confidence: FindingConfidence) -> FindingConfidence:
        """Retrieves configured confidence or default."""
        return self.confidence_overrides.get(rule_id, default_confidence)

    def get_options(self, rule_id: str) -> Dict[str, Any]:
        """Retrieves rule-specific options."""
        return self.rule_options.get(rule_id, {})

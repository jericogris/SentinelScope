"""
SentinelScope Security Rule Engine Package
Provides the SecurityRule common interface, AssessmentContext, RuleRegistry,
and the 8 builtin safe/passive rules.
"""
from shared.enums import RuleStatus
from assessment_engine.rules.base import SecurityRule
from assessment_engine.rules.models import (
    AssessmentContext,
    RuleMetadata,
    RuleEvaluationResult,
    RuleConfiguration,
)
from assessment_engine.rules.registry import RuleRegistry
from assessment_engine.rules.builtin import (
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

__all__ = [
    "SecurityRule",
    "AssessmentContext",
    "RuleMetadata",
    "RuleEvaluationResult",
    "RuleConfiguration",
    "RuleStatus",
    "RuleRegistry",
    "MissingSecurityHeadersRule",
    "WeakCookieAttributesRule",
    "MissingHttpsEnforcementRule",
    "HeaderInformationDisclosureRule",
    "InsecureCorsConfigurationRule",
    "MissingCsrfProtectionRule",
    "ClientSideConfigExposureRule",
    "SensitiveDataInResponseRule",
    "ALL_BUILTIN_RULES",
]

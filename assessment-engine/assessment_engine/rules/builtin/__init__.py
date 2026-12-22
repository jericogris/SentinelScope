"""
Builtin Security Rules Package
Exports the 8 passive security evaluation rules.
"""
from assessment_engine.rules.builtin.headers import (
    MissingSecurityHeadersRule,
    HeaderInformationDisclosureRule,
)
from assessment_engine.rules.builtin.cookies import WeakCookieAttributesRule
from assessment_engine.rules.builtin.transport import MissingHttpsEnforcementRule
from assessment_engine.rules.builtin.cors import InsecureCorsConfigurationRule
from assessment_engine.rules.builtin.csrf import MissingCsrfProtectionRule
from assessment_engine.rules.builtin.client_config import ClientSideConfigExposureRule
from assessment_engine.rules.builtin.sensitive_data import SensitiveDataInResponseRule

ALL_BUILTIN_RULES = [
    MissingSecurityHeadersRule,
    WeakCookieAttributesRule,
    MissingHttpsEnforcementRule,
    HeaderInformationDisclosureRule,
    InsecureCorsConfigurationRule,
    MissingCsrfProtectionRule,
    ClientSideConfigExposureRule,
    SensitiveDataInResponseRule,
]

__all__ = [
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

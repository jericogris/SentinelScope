"""
SentinelScope Weakness Analyzers
Modular, non-destructive security evaluation modules.
"""
from assessment_engine.analyzers.security_headers import SecurityHeadersAnalyzer
from assessment_engine.analyzers.cors_analyzer import CORSAnalyzer
from assessment_engine.analyzers.cookie_flags import CookieFlagsAnalyzer
from assessment_engine.analyzers.information_disclosure import InformationDisclosureAnalyzer

ALL_ANALYZERS = [
    SecurityHeadersAnalyzer,
    CORSAnalyzer,
    CookieFlagsAnalyzer,
    InformationDisclosureAnalyzer,
]

__all__ = [
    "SecurityHeadersAnalyzer",
    "CORSAnalyzer",
    "CookieFlagsAnalyzer",
    "InformationDisclosureAnalyzer",
    "ALL_ANALYZERS",
]

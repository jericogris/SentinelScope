"""
Scoring Module
Provides CVSS v3.1 calculation, severity scoring, and OWASP Top 10 mappings.
"""
from shared.cvss import calculate_cvss31, _round_up
from shared.enums import SeverityLevel, OWASPCategory


class VulnerabilityScorer:
    """Helper class for scoring security findings."""

    @staticmethod
    def calculate(vector_dict: dict) -> tuple[float, SeverityLevel, str]:
        return calculate_cvss31(vector_dict)

    @staticmethod
    def map_owasp(category: str) -> OWASPCategory:
        for cat in OWASPCategory:
            if cat.value.lower().startswith(category.lower()) or cat.name.lower() == category.lower():
                return cat
        return OWASPCategory.A05_SECURITY_MISCONFIGURATION

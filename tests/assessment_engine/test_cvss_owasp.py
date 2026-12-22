"""
CVSS v3.1 and OWASP Mapping Tests
"""
import pytest
from shared.cvss import calculate_cvss31
from shared.enums import SeverityLevel, OWASPCategory


def test_cvss31_critical_rce_metrics():
    # AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H -> 9.8 Critical
    vector = {
        "AV": "N", "AC": "L", "PR": "N", "UI": "N",
        "S": "U", "C": "H", "I": "H", "A": "H"
    }
    score, sev, canonical = calculate_cvss31(vector)
    assert score == 9.8
    assert sev == SeverityLevel.CRITICAL
    assert canonical.startswith("CVSS:3.1/")


def test_cvss31_medium_csp_metrics():
    # Missing CSP: AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N -> 6.1 Medium
    vector = {
        "AV": "N", "AC": "L", "PR": "N", "UI": "R",
        "S": "C", "C": "L", "I": "L", "A": "N"
    }
    score, sev, canonical = calculate_cvss31(vector)
    assert 6.0 <= score <= 6.2
    assert sev == SeverityLevel.MEDIUM


def test_cvss31_informational_zero():
    vector = {
        "AV": "N", "AC": "L", "PR": "N", "UI": "N",
        "S": "U", "C": "N", "I": "N", "A": "N"
    }
    score, sev, canonical = calculate_cvss31(vector)
    assert score == 0.0
    assert sev == SeverityLevel.INFORMATIONAL


def test_owasp_categories_present():
    assert OWASPCategory.A01_BROKEN_ACCESS_CONTROL.value.startswith("A01:2021")
    assert OWASPCategory.A05_SECURITY_MISCONFIGURATION.value.startswith("A05:2021")
    assert OWASPCategory.A07_IDENTIFICATION_AUTH_FAILURES.value.startswith("A07:2021")

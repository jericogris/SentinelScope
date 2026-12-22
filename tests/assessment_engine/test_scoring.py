"""
Tests for Risk Scoring Module
"""
from assessment_engine.scoring.cvss_calculator import RiskScoringEngine
from shared.enums import SeverityLevel

def test_score_calculation_critical():
    # Log4Shell example (Critical 10.0)
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    score = RiskScoringEngine.calculate_score(vector)
    assert score == 10.0
    
    severity = RiskScoringEngine.calculate_severity(vector)
    assert severity == SeverityLevel.CRITICAL

def test_score_calculation_medium():
    # Medium severity example
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"
    score = RiskScoringEngine.calculate_score(vector)
    assert 4.0 <= score <= 6.9
    
    severity = RiskScoringEngine.calculate_severity(vector)
    assert severity == SeverityLevel.MEDIUM

def test_score_calculation_informational():
    # Informational / None
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
    score = RiskScoringEngine.calculate_score(vector)
    assert score == 0.0
    
    severity = RiskScoringEngine.calculate_severity(vector)
    assert severity == SeverityLevel.INFORMATIONAL

def test_impact_explanation():
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"
    explanation = RiskScoringEngine.generate_impact_explanation(vector)
    
    assert "Attack Vector: Network" in explanation
    assert "User Interaction: Required" in explanation
    assert "Low confidentiality impact" in explanation
    assert "Low integrity impact" in explanation
    assert "availability" not in explanation or "No direct impact" not in explanation

def test_invalid_vector():
    vector = "INVALID"
    score = RiskScoringEngine.calculate_score(vector)
    assert score == 0.0
    
    severity = RiskScoringEngine.calculate_severity(vector)
    assert severity == SeverityLevel.INFORMATIONAL
    
    explanation = RiskScoringEngine.generate_impact_explanation(vector)
    assert explanation == "Invalid CVSS vector."

"""
CVSS v3.1 Base Score and Vector Calculator
Implements FIRST.org CVSS v3.1 specification.
"""
import math
from typing import Dict, Any, Tuple
from shared.enums import SeverityLevel


def _round_up(val: float) -> float:
    """CVSS v3.1 round up function: round to 1 decimal place with ceiling for precision."""
    val_int = round(val * 100000)
    if val_int % 10000 == 0:
        return val_int / 100000.0
    return (math.floor(val_int / 10000) + 1) / 10.0


def calculate_cvss31(vector_dict: Dict[str, str]) -> Tuple[float, SeverityLevel, str]:
    """
    Computes CVSS v3.1 Base Score, SeverityLevel, and full canonical Vector string.
    Example vector_dict:
    {
        "AV": "N", "AC": "L", "PR": "N", "UI": "N",
        "S": "U", "C": "N", "I": "L", "A": "N"
    }
    """
    av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    ac_map = {"L": 0.77, "H": 0.44}
    ui_map = {"N": 0.85, "R": 0.62}
    c_map = {"N": 0.0, "L": 0.22, "H": 0.56}
    i_map = {"N": 0.0, "L": 0.22, "H": 0.56}
    a_map = {"N": 0.0, "L": 0.22, "H": 0.56}

    scope = vector_dict.get("S", "U").upper()
    av = av_map.get(vector_dict.get("AV", "N").upper(), 0.85)
    ac = ac_map.get(vector_dict.get("AC", "L").upper(), 0.77)
    ui = ui_map.get(vector_dict.get("UI", "N").upper(), 0.85)

    pr_val = vector_dict.get("PR", "N").upper()
    if scope == "U":
        pr_map = {"N": 0.85, "L": 0.62, "H": 0.27}
    else:
        pr_map = {"N": 0.85, "L": 0.68, "H": 0.50}
    pr = pr_map.get(pr_val, 0.85)

    c = c_map.get(vector_dict.get("C", "N").upper(), 0.0)
    i = i_map.get(vector_dict.get("I", "N").upper(), 0.0)
    a = a_map.get(vector_dict.get("A", "N").upper(), 0.0)

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))

    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * math.pow((iss - 0.02), 15)

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        base_score = 0.0
    else:
        if scope == "U":
            raw_score = min(impact + exploitability, 10.0)
        else:
            raw_score = min(1.08 * (impact + exploitability), 10.0)
        base_score = _round_up(raw_score)

    # Map to Severity
    if base_score == 0.0:
        severity = SeverityLevel.INFORMATIONAL
    elif base_score < 4.0:
        severity = SeverityLevel.LOW
    elif base_score < 7.0:
        severity = SeverityLevel.MEDIUM
    elif base_score < 9.0:
        severity = SeverityLevel.HIGH
    else:
        severity = SeverityLevel.CRITICAL

    # Generate canonical vector string
    canonical_vector = (
        f"CVSS:3.1/AV:{vector_dict.get('AV', 'N')}/AC:{vector_dict.get('AC', 'L')}/"
        f"PR:{pr_val}/UI:{vector_dict.get('UI', 'N')}/S:{scope}/"
        f"C:{vector_dict.get('C', 'N')}/I:{vector_dict.get('I', 'N')}/A:{vector_dict.get('A', 'N')}"
    )

    return base_score, severity, canonical_vector

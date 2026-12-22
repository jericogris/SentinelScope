"""
Risk Scoring Module
Calculates standard CVSS 3.1 scores, severities, and generates impact explanations.
"""
from cvss import CVSS3
from shared.enums import SeverityLevel


class RiskScoringEngine:
    """
    Standard risk scoring based on CVSS.
    We do NOT automatically adjust severity based on confidence, as per requirements.
    Severity is determined purely by the impact and exploitability captured in the CVSS vector.
    """

    @staticmethod
    def get_severity_from_score(score: float) -> SeverityLevel:
        """Maps a CVSS base score to a standard SeverityLevel."""
        if score == 0.0:
            return SeverityLevel.INFORMATIONAL
        elif 0.1 <= score <= 3.9:
            return SeverityLevel.LOW
        elif 4.0 <= score <= 6.9:
            return SeverityLevel.MEDIUM
        elif 7.0 <= score <= 8.9:
            return SeverityLevel.HIGH
        else:
            return SeverityLevel.CRITICAL

    @staticmethod
    def calculate_score(vector: str) -> float:
        """Parses a CVSS vector and returns the base score."""
        try:
            c = CVSS3(vector)
            return c.base_score
        except Exception:
            return 0.0

    @staticmethod
    def calculate_severity(vector: str) -> SeverityLevel:
        """Parses a CVSS vector and returns the corresponding SeverityLevel."""
        score = RiskScoringEngine.calculate_score(vector)
        return RiskScoringEngine.get_severity_from_score(score)

    @staticmethod
    def generate_impact_explanation(vector: str) -> str:
        """Generates a human-readable impact explanation from a CVSS vector."""
        try:
            c = CVSS3(vector)
            metrics = c.metrics

            impacts = []

            # Evaluate C (Confidentiality)
            confidentiality = metrics.get("C", "N")
            if confidentiality == "H":
                impacts.append(
                    "High confidentiality impact: Total loss of confidentiality, resulting in all resources being divulged."
                )
            elif confidentiality == "L":
                impacts.append(
                    "Low confidentiality impact: Some restricted information is obtained, but the attacker cannot control what is obtained."
                )

            # Evaluate I (Integrity)
            integrity = metrics.get("I", "N")
            if integrity == "H":
                impacts.append(
                    "High integrity impact: Total loss of integrity, or a complete loss of protection."
                )
            elif integrity == "L":
                impacts.append(
                    "Low integrity impact: Modification of data is possible, but the attacker cannot control the consequence."
                )

            # Evaluate A (Availability)
            availability = metrics.get("A", "N")
            if availability == "H":
                impacts.append(
                    "High availability impact: Total loss of availability, fully denying access to resources."
                )
            elif availability == "L":
                impacts.append(
                    "Low availability impact: Reduced performance or interruptions in resource availability."
                )

            if not impacts:
                impacts.append("No direct impact to confidentiality, integrity, or availability.")

            # Evaluate AV (Attack Vector)
            av = metrics.get("AV", "N")
            av_str = {
                "N": "Network",
                "A": "Adjacent Network",
                "L": "Local",
                "P": "Physical",
            }.get(av, "Unknown")

            # Evaluate AC (Attack Complexity)
            ac = metrics.get("AC", "L")
            ac_str = "Low" if ac == "L" else "High"

            # Evaluate PR (Privileges Required)
            pr = metrics.get("PR", "N")
            pr_str = "None" if pr == "N" else ("Low" if pr == "L" else "High")
            
            # Evaluate UI (User Interaction)
            ui = metrics.get("UI", "N")
            ui_str = "None" if ui == "N" else "Required"

            vector_explanation = (
                f"Attack Vector: {av_str}. Attack Complexity: {ac_str}. "
                f"Privileges Required: {pr_str}. User Interaction: {ui_str}."
            )

            return vector_explanation + "\n\n" + "\n".join(impacts)

        except Exception:
            return "Invalid CVSS vector."

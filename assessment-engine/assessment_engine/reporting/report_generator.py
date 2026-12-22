"""
Professional Security Assessment Reporting Engine
Generates HTML, PDF, and JSON reports.
"""
from typing import List, Dict, Any
from datetime import datetime
import json
import markdown
from fpdf import FPDF

from shared.enums import SeverityLevel, FindingStatus

class ReportGenerator:
    @staticmethod
    def _get_status_str(f: Any) -> str:
        val = getattr(f, "status", "")
        return val.value if hasattr(val, "value") else str(val)

    @staticmethod
    def _get_severity_str(f: Any) -> str:
        val = getattr(f, "severity", "")
        return val.value if hasattr(val, "value") else str(val)

    @staticmethod
    def _get_owasp_str(f: Any) -> str:
        val = getattr(f, "owasp_category", "")
        return val.value if hasattr(val, "value") else str(val)

    @staticmethod
    def _get_remediation_str(f: Any) -> str:
        val = getattr(f, "remediation_status", "")
        return val.value if hasattr(val, "value") else str(val)

    @staticmethod
    def _get_reproducible_curl(f: Any) -> str:
        v = getattr(f, "verification", None)
        if not v:
            return ""
        if isinstance(v, dict):
            return v.get("reproducible_curl") or ""
        return getattr(v, "reproducible_curl", "") or ""

    @classmethod
    def calculate_risk_score(cls, findings: List[Any]) -> float:
        confirmed = [
            f for f in findings
            if cls._get_status_str(f) in (FindingStatus.CONFIRMED_FINDING.value, "CONFIRMED_FINDING")
        ]
        if not confirmed:
            return 0.0

        weights = {
            "CRITICAL": 25.0,
            "HIGH": 15.0,
            "MEDIUM": 8.0,
            "LOW": 3.0,
            "INFORMATIONAL": 0.5,
        }
        total_weight = sum(weights.get(cls._get_severity_str(f).upper(), 2.0) for f in confirmed)
        return min(round(total_weight, 1), 100.0)

    @classmethod
    def _prepare_data(cls, target_info: Dict[str, Any], assessment_info: Dict[str, Any], findings: List[Any]) -> Dict[str, Any]:
        confirmed = [f for f in findings if cls._get_status_str(f) in (FindingStatus.CONFIRMED_FINDING.value, "CONFIRMED_FINDING")]
        needs_review = [f for f in findings if cls._get_status_str(f) == "NEEDS_REVIEW"]
        rejected = [f for f in findings if cls._get_status_str(f) == "FALSE_POSITIVE" or cls._get_status_str(f) == "REJECTED"]
        detected = [f for f in findings if cls._get_status_str(f) in (FindingStatus.POTENTIAL_WEAKNESS.value, "POTENTIAL_WEAKNESS")]

        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFORMATIONAL": 0}
        for f in confirmed:
            s_name = cls._get_severity_str(f).upper()
            sev_counts[s_name] = sev_counts.get(s_name, 0) + 1

        owasp_counts = {}
        for f in confirmed:
            cat = cls._get_owasp_str(f)
            owasp_counts[cat] = owasp_counts.get(cat, 0) + 1

        findings_data = []
        for f in findings:
            findings_data.append({
                "title": getattr(f, "title", "Untitled Finding"),
                "severity": cls._get_severity_str(f),
                "confidence": getattr(f, "confidence", "UNKNOWN"),
                "cvss_score": getattr(f, "cvss_score", 0.0),
                "cvss_vector": getattr(f, "cvss_vector", ""),
                "owasp_category": cls._get_owasp_str(f),
                "affected_endpoint": getattr(f, "affected_endpoint", ""),
                "description": getattr(f, "description", ""),
                "evidence": getattr(f, "evidence", {}),
                "remediation": getattr(f, "remediation", "") or getattr(f, "remediation_advice", ""),
                "remediation_code_snippet": getattr(f, "remediation_code_snippet", ""),
                "status": cls._get_status_str(f),
                "remediation_status": cls._get_remediation_str(f),
                "reproducible_curl": cls._get_reproducible_curl(f)
            })

        return {
            "target": target_info,
            "assessment": assessment_info,
            "risk_score": cls.calculate_risk_score(findings),
            "severity_summary": sev_counts,
            "owasp_distribution": owasp_counts,
            "findings": findings_data,
            "stats": {
                "total": len(findings),
                "confirmed": len(confirmed),
                "needs_review": len(needs_review),
                "rejected": len(rejected),
                "detected": len(detected)
            }
        }

    @classmethod
    def generate_json(cls, target_info: Dict[str, Any], assessment_info: Dict[str, Any], findings: List[Any]) -> str:
        data = cls._prepare_data(target_info, assessment_info, findings)
        return json.dumps(data, indent=2)

    @classmethod
    def generate_markdown(cls, target_info: Dict[str, Any], assessment_info: Dict[str, Any], findings: List[Any]) -> str:
        data = cls._prepare_data(target_info, assessment_info, findings)
        now = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
        
        lines = [
            f"# SentinelScope Security Assessment Report",
            f"**Generated**: {now}",
            "",
            "## 1. Executive Summary",
            f"SentinelScope completed an automated security assessment on **{data['target'].get('name')}**. ",
            f"The aggregate risk score is **{data['risk_score']} / 100**.",
            "",
            f"- **Confirmed Vulnerabilities**: {data['stats']['confirmed']}",
            f"- **Unconfirmed Detections**: {data['stats']['detected']}",
            f"- **Items Needing Review**: {data['stats']['needs_review']}",
            f"- **Rejected/False Positives**: {data['stats']['rejected']}",
            "",
            "> **Note**: Unconfirmed detections are NOT classified as vulnerabilities until they pass the evidence-based validation gate.",
            "",
            "## 2. Assessment Scope",
            "The assessment was strictly limited to authorized domains and explicitly allowed path prefixes. Out-of-scope targets were ignored.",
            "",
            "## 3. Assessment Methodology",
            "The SentinelScope engine performed surface discovery, executed enabled security rules, and subjected every detection to an Evidence-First Validation Gate. A finding is only marked CONFIRMED if reproducible evidence is captured.",
            "",
            "## 4. Target Information",
            f"- **Target Name**: {data['target'].get('name')}",
            f"- **Target URL**: {data['target'].get('target_url')}",
            f"- **Assessment ID**: {data['assessment'].get('id')}",
            f"- **Started At**: {data['assessment'].get('started_at')}",
            f"- **Completed At**: {data['assessment'].get('completed_at')}",
            "",
            "## 5. Severity Summary",
        ]

        for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]:
            lines.append(f"- **{s}**: {data['severity_summary'].get(s, 0)}")

        lines.extend([
            "",
            "## 6. OWASP Distribution"
        ])
        if not data['owasp_distribution']:
            lines.append("No OWASP categories were flagged.")
        for cat, count in data['owasp_distribution'].items():
            lines.append(f"- **{cat}**: {count}")

        lines.extend([
            "",
            "## 7. Security Findings & Evidence",
            ""
        ])

        if not data['findings']:
            lines.append("*No findings to report.*")
        else:
            for idx, f in enumerate(data['findings'], 1):
                # Ensure we clearly distinguish status
                status_label = f['status']
                vuln_prefix = "VULNERABILITY" if status_label in ("CONFIRMED_FINDING", "CONFIRMED") else "UNCONFIRMED DETECTION"

                lines.extend([
                    f"### {idx}. [{f['severity']}] {f['title']}",
                    f"**Status**: `{status_label}` | **OWASP Category**: `{f['owasp_category']}` | **Confidence**: `{f['confidence']}`",
                    f"**CVSS v3.1**: `{f['cvss_score']}` (`{f['cvss_vector']}`)",
                    f"**Affected Endpoint**: `{f['affected_endpoint']}`",
                    "",
                    f"#### Description",
                    f"{f['description']}",
                    "",
                    f"#### Evidence",
                ])

                if f['reproducible_curl']:
                    lines.extend([
                        "**Reproducible cURL**:",
                        "```bash",
                        f"{f['reproducible_curl']}",
                        "```",
                        ""
                    ])
                
                if f['evidence']:
                    lines.extend([
                        "**Evidence Data**:",
                        "```json",
                        json.dumps(f['evidence'], indent=2),
                        "```",
                        ""
                    ])
                
                lines.extend([
                    f"#### Remediation Recommendations",
                    f"{f['remediation']}",
                ])

                if f['remediation_code_snippet']:
                    lines.extend([
                        "",
                        "**Recommended Snippet**:",
                        "```",
                        f"{f['remediation_code_snippet']}",
                        "```"
                    ])

                lines.extend([
                    "",
                    f"#### Re-test Status",
                    f"**Current State**: `{f['remediation_status']}`",
                    "",
                    "---",
                    ""
                ])

        lines.extend([
            "## 8. Assessment Timeline",
            f"- **Start Time**: {data['assessment'].get('started_at')}",
            f"- **End Time**: {data['assessment'].get('completed_at')}",
            f"- **Total Findings Examined**: {data['stats']['total']}"
        ])

        return "\n".join(lines)

    @classmethod
    def generate_html(cls, target_info: Dict[str, Any], assessment_info: Dict[str, Any], findings: List[Any]) -> str:
        md_text = cls.generate_markdown(target_info, assessment_info, findings)
        html_body = markdown.markdown(md_text, extensions=['fenced_code', 'tables'])
        
        return f"""
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="utf-8">
            <title>SentinelScope Security Report</title>
            <style>
                body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; line-height: 1.6; color: #333; max-width: 1000px; margin: 0 auto; padding: 2rem; }}
                h1, h2, h3, h4 {{ color: #111; }}
                h1 {{ border-bottom: 2px solid #eaecef; padding-bottom: .3em; }}
                h2 {{ border-bottom: 1px solid #eaecef; padding-bottom: .3em; margin-top: 2em; }}
                pre {{ background-color: #f6f8fa; padding: 16px; border-radius: 6px; overflow: auto; font-size: 13px; }}
                code {{ font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace; background-color: rgba(27,31,35,0.05); padding: .2em .4em; border-radius: 3px; font-size: 85%; }}
                pre code {{ background-color: transparent; padding: 0; }}
                blockquote {{ padding: 0 1em; color: #6a737d; border-left: .25em solid #dfe2e5; margin: 0; }}
                table {{ border-collapse: collapse; width: 100%; margin-bottom: 1rem; }}
                th, td {{ padding: 8px; border: 1px solid #dfe2e5; }}
                th {{ background-color: #f6f8fa; }}
            </style>
        </head>
        <body>
            {html_body}
        </body>
        </html>
        """

    @classmethod
    def generate_pdf(cls, target_info: Dict[str, Any], assessment_info: Dict[str, Any], findings: List[Any]) -> bytes:
        html_content = cls.generate_html(target_info, assessment_info, findings)
        
        pdf = FPDF()
        pdf.add_page()
        # fpdf2 allows write_html
        pdf.write_html(html_content)
        
        return pdf.output()

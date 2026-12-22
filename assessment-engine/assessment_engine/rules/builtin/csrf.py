"""
Cross-Site Request Forgery (CSRF) Security Rules
Audits Missing Anti-CSRF Protection on State-Modifying HTML Forms.
"""
from typing import Dict, Any, List

from shared.enums import (
    SeverityLevel,
    FindingConfidence,
    OWASPCategory,
    RuleStatus,
)
from shared.models import HttpEvidence
from assessment_engine.rules.base import SecurityRule
from assessment_engine.rules.models import AssessmentContext, RuleEvaluationResult


class MissingCsrfProtectionRule(SecurityRule):
    """
    Audits discovered HTML forms to identify state-modifying actions (POST, PUT, DELETE)
    that lack anti-CSRF token parameters.
    """
    rule_id = "RULE-SEC-006"
    name = "Missing CSRF Protection Indicators"
    description = (
        "Inspects state-modifying HTML forms (POST, PUT, DELETE) to verify the presence of "
        "anti-CSRF challenge tokens or protective request headers."
    )
    category = "Broken Access Control"
    owasp_category = OWASPCategory.A01_BROKEN_ACCESS_CONTROL
    severity = SeverityLevel.MEDIUM
    confidence = FindingConfidence.HIGH
    prerequisites = ["forms"]
    remediation = (
        "Implement synchronized anti-CSRF tokens for all state-changing requests, validate the Origin/Referer "
        "headers, and set SameSite=Lax or SameSite=Strict on all authentication cookies."
    )
    evidence_requirements = ["form_action", "form_method", "form_inputs", "endpoint_url"]

    def check(self, context: AssessmentContext) -> RuleEvaluationResult:
        forms = context.get_forms()
        if not forms:
            return self._create_result(
                status=RuleStatus.NOT_APPLICABLE,
                message="No HTML forms discovered in application surface.",
            )

        # Filter state-modifying forms
        state_forms = [f for f in forms if f.method.upper() in ("POST", "PUT", "DELETE", "PATCH")]
        if not state_forms:
            return self._create_result(
                status=RuleStatus.NOT_APPLICABLE,
                message=f"Discovered {len(forms)} form(s), but none utilize state-modifying HTTP methods (POST/PUT/DELETE).",
            )

        unprotected_forms = []
        for form in state_forms:
            if not form.has_csrf_token:
                unprotected_forms.append(form)

        target_url = context.target_url or "target"

        if not unprotected_forms:
            return self._create_result(
                status=RuleStatus.PASS,
                message=f"All {len(state_forms)} state-modifying form(s) include anti-CSRF tokens.",
                evidence={"protected_forms": [f.action for f in state_forms]}
            )

        findings = []
        for form in unprotected_forms:
            input_names = [inp.name for inp in form.inputs]
            is_auth = form.is_auth_related
            sev = SeverityLevel.HIGH if is_auth else SeverityLevel.MEDIUM

            finding = self.create_candidate_finding(
                title=f"Missing Anti-CSRF Token on Form: {form.action}",
                description=(
                    f"A state-modifying HTML form targeting '{form.action}' via HTTP {form.method} "
                    f"does not include an anti-CSRF token parameter (inputs: {', '.join(input_names) or 'none'})."
                ),
                affected_endpoint=form.action,
                evidence=HttpEvidence(
                    endpoint=form.action,
                    method=form.method,
                    response_status=200,
                    response_headers={},
                    extracted_token_or_proof=f"Form Action: {form.action}; Method: {form.method}; Inputs: {input_names}"
                ),
                remediation_advice="Add an anti-CSRF token hidden input field and validate it server-side on submission."
            )
            finding.severity = sev
            findings.append(finding)

        return self._create_result(
            status=RuleStatus.FAIL,
            message=f"Found {len(unprotected_forms)} state-modifying form(s) without anti-CSRF protection.",
            findings=findings,
            evidence={
                "unprotected_forms": [
                    {"action": f.action, "method": f.method, "inputs": [i.name for i in f.inputs]}
                    for f in unprotected_forms
                ],
                "endpoint": target_url
            }
        )

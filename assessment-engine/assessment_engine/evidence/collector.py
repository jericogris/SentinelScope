"""
EvidenceCollector
=================
High-level entry point that the AssessmentOrchestrator calls to capture,
sanitize, and persist evidence for every confirmed or review-required finding.

Workflow
--------
For each CandidateFinding whose status is CONFIRMED or NEEDS_REVIEW:

    1. Build an ``HttpMetadataEvidence`` record from the finding's HTTP
       capture (if any).
    2. Build a ``RuleOutputEvidence`` record from the rule result.
    3. Build a ``ValidationResultEvidence`` record from the validation gate.
    4. Optionally build an ``EndpointMetadataEvidence`` record.
    5. Run ALL records through ``EvidenceSanitizer`` (defence-in-depth).
    6. Enforce size limits.
    7. Persist via the injected ``EvidenceStorage`` backend.
    8. Return the list of storage references so they can be attached to the
       finding in the database.

Security invariants
-------------------
* ``EvidenceSanitizer`` is applied to every field before ``storage.save()``.
* ``storage.save()`` also calls ``_enforce_sanitization_and_size()`` as a
  second layer of defence.
* The collector NEVER logs raw header values or body content.
* Passwords, API keys, tokens, cookies, and Authorization headers are
  redacted at two independent layers.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from shared.enums import FindingStatus

from assessment_engine.core.base_analyzer import CandidateFinding
from assessment_engine.evidence.models import (
    EvidenceBase,
    EvidenceProvenance,
    HttpMetadataEvidence,
    EndpointMetadataEvidence,
    RuleOutputEvidence,
    ValidationResultEvidence,
)
from assessment_engine.evidence.sanitizer import EvidenceSanitizer
from assessment_engine.evidence.storage import EvidenceStorage, NullEvidenceStorage

logger = logging.getLogger("sentinelscope.evidence.collector")

# Statuses that warrant evidence capture
_CAPTURE_STATUSES = frozenset(
    {
        FindingStatus.CONFIRMED,
        FindingStatus.CONFIRMED_FINDING,
        FindingStatus.NEEDS_REVIEW,
    }
)


class EvidenceCollector:
    """
    Assembles and persists evidence for findings that have cleared the
    validation gate.

    Parameters
    ----------
    storage:
        The storage backend to use.  Defaults to ``NullEvidenceStorage``
        so that instantiation without arguments is safe in unit tests.
    assessment_id:
        Must be provided for production use.  Used as provenance for every
        evidence record.
    """

    def __init__(
        self,
        storage: Optional[EvidenceStorage] = None,
        assessment_id: str = "unknown",
    ) -> None:
        self.storage = storage or NullEvidenceStorage()
        self.assessment_id = assessment_id

    # ------------------------------------------------------------------
    # Public
    # ------------------------------------------------------------------

    async def collect_for_finding(
        self,
        finding: CandidateFinding,
        *,
        finding_id: Optional[str] = None,
        raw_request_headers: Optional[Dict[str, str]] = None,
        raw_request_body: Optional[str] = None,
        raw_response_headers: Optional[Dict[str, str]] = None,
        raw_response_body: Optional[str] = None,
        response_status: Optional[int] = None,
        endpoint_metadata: Optional[Dict[str, Any]] = None,
    ) -> List[str]:
        """
        Collect all evidence types for *finding* and persist them.

        Only runs for findings whose status is CONFIRMED or NEEDS_REVIEW.

        Returns
        -------
        List[str]
            Storage references (file paths / object keys) for all persisted
            evidence records, in the order they were saved.
        """
        if finding.status not in _CAPTURE_STATUSES:
            logger.debug(
                "Skipping evidence collection for finding '%s' (status=%s)",
                finding.title,
                finding.status,
            )
            return []

        references: List[str] = []
        provenance = EvidenceProvenance(
            assessment_id=self.assessment_id,
            finding_id=finding_id,
            collector=f"{type(self).__module__}.{type(self).__qualname__}",
        )

        # 1. HTTP metadata evidence
        http_ev = self._build_http_metadata(
            finding=finding,
            provenance=provenance,
            raw_request_headers=raw_request_headers,
            raw_request_body=raw_request_body,
            raw_response_headers=raw_response_headers,
            raw_response_body=raw_response_body,
            response_status=response_status,
        )
        if http_ev:
            ref = await self.storage.save(http_ev)
            references.append(ref)
            logger.debug("Saved HTTP metadata evidence: %s", ref)

        # 2. Rule output evidence
        rule_ev = self._build_rule_output(finding=finding, provenance=provenance)
        if rule_ev:
            ref = await self.storage.save(rule_ev)
            references.append(ref)
            logger.debug("Saved rule output evidence: %s", ref)

        # 3. Validation result evidence
        val_ev = self._build_validation_result(finding=finding, provenance=provenance)
        if val_ev:
            ref = await self.storage.save(val_ev)
            references.append(ref)
            logger.debug("Saved validation result evidence: %s", ref)

        # 4. Endpoint metadata evidence (optional)
        if endpoint_metadata:
            ep_ev = self._build_endpoint_metadata(
                finding=finding,
                provenance=provenance,
                metadata=endpoint_metadata,
            )
            if ep_ev:
                ref = await self.storage.save(ep_ev)
                references.append(ref)
                logger.debug("Saved endpoint metadata evidence: %s", ref)

        return references

    async def collect_screenshot(
        self,
        image_bytes: bytes,
        finding_id: Optional[str] = None,
        url_at_capture: str = "",
        mime_type: str = "image/png",
    ) -> Optional[str]:
        """
        Persist a Playwright screenshot and return its storage reference.
        Screenshots are stored in a dedicated subdirectory and never processed
        through text-based sanitization.
        """
        try:
            path = await self.storage.save_screenshot(
                assessment_id=self.assessment_id,
                finding_id=finding_id,
                image_bytes=image_bytes,
                mime_type=mime_type,
            )
            logger.debug("Saved screenshot evidence: %s", path)
            return path
        except Exception as exc:
            logger.error("Failed to save screenshot: %s", exc)
            return None

    # ------------------------------------------------------------------
    # Evidence builders (sanitize at point of construction)
    # ------------------------------------------------------------------

    def _build_http_metadata(
        self,
        *,
        finding: CandidateFinding,
        provenance: EvidenceProvenance,
        raw_request_headers: Optional[Dict[str, str]],
        raw_request_body: Optional[str],
        raw_response_headers: Optional[Dict[str, str]],
        raw_response_body: Optional[str],
        response_status: Optional[int],
    ) -> Optional[HttpMetadataEvidence]:
        # Pull HTTP evidence from the finding if direct params not provided
        http_ev = finding.evidence
        if http_ev and hasattr(http_ev, "endpoint"):
            url = http_ev.endpoint
            method = getattr(http_ev, "method", "GET")
            req_hdrs = dict(getattr(http_ev, "request_headers", {}))
            req_body = getattr(http_ev, "request_body", None)
            resp_hdrs = dict(getattr(http_ev, "response_headers", {}))
            resp_body = getattr(http_ev, "response_snippet", None)
            status = getattr(http_ev, "response_status", 0)
        else:
            url = finding.affected_endpoint
            method = "GET"
            req_hdrs = raw_request_headers or {}
            req_body = raw_request_body
            resp_hdrs = raw_response_headers or {}
            resp_body = raw_response_body
            status = response_status or 0

        # ---- SANITIZE ----
        san_req_hdrs = EvidenceSanitizer.sanitize_headers(req_hdrs)
        san_resp_hdrs = EvidenceSanitizer.sanitize_headers(resp_hdrs)
        san_req_body = EvidenceSanitizer.sanitize_body(req_body)
        san_resp_body = EvidenceSanitizer.sanitize_body(resp_body)

        # Build a curl-style reproduction command (already sanitized headers)
        curl_parts = [f"curl -i -X {method.upper()} '{url}'"]
        for k, v in san_req_hdrs.items():
            curl_parts.append(f"-H '{k}: {v}'")
        if san_req_body:
            curl_parts.append(f"-d '{san_req_body[:200]}'")
        reproducible = " \\\n  ".join(curl_parts)

        return HttpMetadataEvidence(
            provenance=provenance,
            description=(
                f"HTTP traffic evidence for finding: {finding.title} "
                f"[{finding.owasp_category.value if hasattr(finding.owasp_category, 'value') else finding.owasp_category}]"
            ),
            url=url,
            method=method.upper(),
            request_headers=san_req_hdrs,
            request_body_snippet=san_req_body,
            response_status=status,
            response_headers=san_resp_hdrs,
            response_body_snippet=san_resp_body,
            reproducible_request=reproducible,
        )

    @staticmethod
    def _build_rule_output(
        *,
        finding: CandidateFinding,
        provenance: EvidenceProvenance,
    ) -> Optional[RuleOutputEvidence]:
        if not finding.rule_id:
            return None

        owasp = (
            finding.owasp_category.value
            if hasattr(finding.owasp_category, "value")
            else str(finding.owasp_category)
        )

        # Sanitize any arbitrary data in finding's evidence dict
        evidence_dict: Dict[str, Any] = {}
        if finding.evidence and hasattr(finding.evidence, "model_dump"):
            raw = finding.evidence.model_dump(mode="json")
            evidence_dict = EvidenceSanitizer.sanitize_dict(raw)
        elif isinstance(finding.evidence, dict):
            evidence_dict = EvidenceSanitizer.sanitize_dict(finding.evidence)

        return RuleOutputEvidence(
            provenance=provenance,
            description=f"Rule '{finding.rule_id}' output for: {finding.title}",
            rule_id=finding.rule_id,
            rule_name=finding.title,
            owasp_category=owasp,
            rule_status=finding.status.value if hasattr(finding.status, "value") else str(finding.status),
            rule_data=evidence_dict,
            rule_explanation=finding.description[:1024],
        )

    @staticmethod
    def _build_validation_result(
        *,
        finding: CandidateFinding,
        provenance: EvidenceProvenance,
    ) -> Optional[ValidationResultEvidence]:
        vr = finding.validation_result
        if not vr:
            return None

        return ValidationResultEvidence(
            provenance=provenance,
            description=f"Validation gate result for: {finding.title}",
            validation_status=vr.result.value if hasattr(vr.result, "value") else str(vr.result),
            confidence=vr.confidence.value if hasattr(vr.confidence, "value") else str(vr.confidence),
            evidence_quality=vr.evidence_quality.value if hasattr(vr.evidence_quality, "value") else str(vr.evidence_quality),
            repeatability=vr.repeatability,
            attempt_count=vr.attempt_count,
            explanation=EvidenceSanitizer.sanitize_body(vr.explanation) or "",
            false_positive_indicators=vr.false_positive_indicators,
            details=EvidenceSanitizer.sanitize_dict(vr.details),
        )

    @staticmethod
    def _build_endpoint_metadata(
        *,
        finding: CandidateFinding,
        provenance: EvidenceProvenance,
        metadata: Dict[str, Any],
    ) -> Optional[EndpointMetadataEvidence]:
        return EndpointMetadataEvidence(
            provenance=provenance,
            description=f"Endpoint metadata for: {finding.affected_endpoint}",
            url=finding.affected_endpoint,
            method=metadata.get("method", "GET"),
            source=metadata.get("source", "unknown"),
            status_code=metadata.get("status_code"),
            content_type=metadata.get("content_type"),
            authentication_required=metadata.get("authentication_required", False),
            parameters=metadata.get("parameters", []),
            technologies=metadata.get("technologies", []),
        )


# Re-export the legacy SENSITIVE_HEADERS constant for backwards compatibility
from assessment_engine.evidence.sanitizer import SENSITIVE_HEADERS  # noqa: E402, F401

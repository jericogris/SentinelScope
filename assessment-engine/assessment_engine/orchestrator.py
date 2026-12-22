"""
Assessment Orchestrator
Coordinates Surface Discovery, Modular Weakness Analyzers, and Two-Phase Verification.
"""
from typing import List, Dict, Any, Optional
import httpx
import logging

from shared.enums import (
    AssessmentProfile,
    AssessmentStatus,
    FindingStatus,
    OWASPCategory,
    SeverityLevel,
)
from assessment_engine.core.scope_guard import ScopeGuard, ScopeViolationError
from assessment_engine.core.base_analyzer import CandidateFinding
from assessment_engine.surface_discovery.crawler import DiscoveredSurface, DiscoveredForm
from assessment_engine.discovery.engine import DiscoveryEngine
from assessment_engine.discovery.models import DiscoveryResult
from assessment_engine.analyzers.security_headers import SecurityHeadersAnalyzer
from assessment_engine.analyzers.cors_analyzer import CORSAnalyzer
from assessment_engine.analyzers.cookie_flags import CookieFlagsAnalyzer
from assessment_engine.analyzers.information_disclosure import InformationDisclosureAnalyzer
from assessment_engine.validation.verifier import TwoPhaseVerifier
from assessment_engine.validation.engine import ValidationEngine
from assessment_engine.evidence.collector import EvidenceCollector
from assessment_engine.evidence.storage import (
    EvidenceStorage,
    NullEvidenceStorage,
)

logger = logging.getLogger("sentinelscope.engine")


class AssessmentOrchestrator:
    def __init__(
        self,
        scope_guard: ScopeGuard,
        profile: AssessmentProfile = AssessmentProfile.FULL_AUDIT,
        timeout: float = 10.0,
        user_agent: str = "SentinelScope-Security-Audit/1.0 (+authorized-security-assessment)",
        assessment_id: str = "unknown",
        evidence_storage: Optional[EvidenceStorage] = None,
    ):
        self.scope_guard = scope_guard
        self.profile = profile
        self.timeout = timeout
        self.user_agent = user_agent
        self.assessment_id = assessment_id
        self.verifier = TwoPhaseVerifier(timeout=timeout)
        self.validation_engine = ValidationEngine(timeout=timeout)

        # Evidence collection layer – NullEvidenceStorage when not injected
        _storage = evidence_storage or NullEvidenceStorage()
        self.evidence_collector = EvidenceCollector(
            storage=_storage,
            assessment_id=assessment_id,
        )

    def _get_active_analyzers(self):
        """Selects analyzers according to the assessment profile."""
        if self.profile == AssessmentProfile.HEADERS_AND_SSL:
            return [SecurityHeadersAnalyzer()]
        elif self.profile == AssessmentProfile.CORS_AND_COOKIES:
            return [CORSAnalyzer(), CookieFlagsAnalyzer()]
        elif self.profile == AssessmentProfile.SURFACE_DISCOVERY:
            return []
        else:  # FULL_AUDIT
            return [
                SecurityHeadersAnalyzer(),
                CORSAnalyzer(),
                CookieFlagsAnalyzer(),
                InformationDisclosureAnalyzer(),
            ]

    async def execute(
        self, target_url: str, progress_callback=None
    ) -> Dict[str, Any]:
        """
        Executes complete assessment workflow:
        1. Scope Guard check
        2. Surface discovery
        3. Analyzer evaluation
        4. Two-phase verification + Evidence-First Validation Gate
        5. Secure evidence collection for confirmed/review findings
        """
        # Inviolable scope check
        self.scope_guard.validate_url(target_url)

        headers = {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
        }

        async with httpx.AsyncClient(
            headers=headers, timeout=self.timeout, follow_redirects=True, verify=False
        ) as client:
            if progress_callback:
                await progress_callback(AssessmentStatus.DISCOVERING)
            
            # 1. Surface Discovery
            discovery_engine = DiscoveryEngine(
                scope_guard=self.scope_guard,
                enable_browser=True,
                max_depth=2,
                max_urls=25,
                timeout_seconds=self.timeout,
                user_agent=self.user_agent,
            )
            discovery_result: DiscoveryResult = await discovery_engine.run(
                target_url=target_url,
                client=client,
            )

            # Build backwards-compatible surface representation
            discovered_surface = DiscoveredSurface(
                base_url=target_url,
                discovered_urls=discovery_result.pages,
                forms=[
                    DiscoveredForm(
                        action=f.action,
                        method=f.method,
                        inputs=[inp.name for inp in f.inputs],
                        has_csrf_token=f.has_csrf_token,
                    )
                    for f in discovery_result.forms
                ],
                technologies=discovery_result.technologies,
                api_endpoints=[ep.url for ep in discovery_result.api_endpoints],
                initial_headers={
                    k: v
                    for k, v in discovery_result.security_headers.items()
                    if v is not None
                },
            )

            if progress_callback:
                await progress_callback(AssessmentStatus.SCANNING)

            # 2. Analyze
            analyzers = self._get_active_analyzers()
            candidates: List[CandidateFinding] = []

            context = {
                "surface": discovered_surface,
                "discovery_result": discovery_result,
                "profile": self.profile,
            }

            for analyzer in analyzers:
                try:
                    found = await analyzer.analyze(
                        target_url, client, self.scope_guard, context
                    )
                    candidates.extend(found)
                except Exception as e:
                    logger.error("Error executing analyzer %s: %s", analyzer.name, e)

            if progress_callback:
                await progress_callback(AssessmentStatus.VALIDATING)

            # 3. Two-Phase Verification + Validation Gate + Evidence Collection
            final_findings: List[CandidateFinding] = []
            for candidate in candidates:
                # 3a. Secondary probe verification
                verified_finding = await self.verifier.verify(candidate, client)

                # 3b. Evidence-First Validation Gate
                await self.validation_engine.validate(
                    verified_finding,
                    client=client,
                    scope_allowed_domains=self.scope_guard.allowed_domains,
                )

                # 3c. Secure evidence collection (CONFIRMED + NEEDS_REVIEW only)
                evidence_refs: List[str] = []
                try:
                    evidence_refs = await self.evidence_collector.collect_for_finding(
                        verified_finding,
                        finding_id=None,  # DB ID assigned later by the dispatcher
                    )
                except Exception as ev_err:
                    logger.error(
                        "Evidence collection failed for '%s': %s",
                        verified_finding.title,
                        ev_err,
                    )

                # Attach storage references so the DB dispatcher can persist them
                verified_finding.verification_probe_info = (
                    verified_finding.verification_probe_info or {}
                )
                verified_finding.verification_probe_info["evidence_refs"] = evidence_refs

                final_findings.append(verified_finding)

            if progress_callback:
                await progress_callback(AssessmentStatus.GENERATING_REPORT)

            return {
                "target_url": target_url,
                "profile": self.profile.value,
                "discovery_result": (
                    discovery_result.model_dump(mode="json")
                    if hasattr(discovery_result, "model_dump")
                    else discovery_result.dict()
                ),
                "discovered_endpoints": discovery_result.endpoints,
                "discovered_surface": discovered_surface.dict(),
                "findings": final_findings,
                "summary": {
                    "total_candidates": len(candidates),
                    "confirmed_count": len(
                        [
                            f for f in final_findings
                            if f.status in (FindingStatus.CONFIRMED, FindingStatus.CONFIRMED_FINDING)
                        ]
                    ),
                    "potential_count": len(
                        [
                            f for f in final_findings
                            if f.status in (FindingStatus.POTENTIAL_WEAKNESS, FindingStatus.DETECTED)
                        ]
                    ),
                    "rejected_count": len(
                        [
                            f for f in final_findings
                            if f.status in (FindingStatus.FALSE_POSITIVE, FindingStatus.REJECTED)
                        ]
                    ),
                    "needs_review_count": len(
                        [f for f in final_findings if f.status == FindingStatus.NEEDS_REVIEW]
                    ),
                    "discovered_endpoints_count": len(discovery_result.endpoints),
                    "auth_boundaries_count": len(discovery_result.auth_boundaries),
                },
            }

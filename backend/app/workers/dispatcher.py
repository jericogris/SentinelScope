"""
Assessment Job Dispatcher
Executes security assessment pipeline asynchronously. Supports in-process async worker or Celery.
"""
import asyncio
from datetime import datetime
from typing import Optional, Any
import logging
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.database import AsyncSessionLocal
from backend.app.models.target import Target
from backend.app.models.assessment import Assessment
from backend.app.models.finding import Finding
from backend.app.models.endpoint import Endpoint
from backend.app.models.user import User
from backend.app.models.audit_log import AuditLog
from backend.app.core.config import settings
from shared.enums import (
    AssessmentStatus,
    AssessmentProfile,
    SeverityLevel,
)
from assessment_engine.core.scope_guard import ScopeGuard, ScopeViolationError
from assessment_engine.core.target_scope_validator import TargetScopeValidator, TargetScopeValidationError
from assessment_engine.orchestrator import AssessmentOrchestrator

logger = logging.getLogger("sentinelscope.worker")


async def run_assessment_pipeline(assessment_id: str, db: Optional[AsyncSession] = None):
    """Core assessment runner function executed in background or with explicit session."""
    if db is not None:
        await _run_pipeline_core(assessment_id, db)
    else:
        async with AsyncSessionLocal() as session:
            await _run_pipeline_core(assessment_id, session)


async def _run_pipeline_core(assessment_id: str, db):
    # Load assessment and target
    result = await db.execute(select(Assessment).where(Assessment.id == assessment_id))
    assessment = result.scalar_one_or_none()
    if not assessment:
        logger.error(f"Assessment {assessment_id} not found.")
        return

    # Check if already cancelled
    if assessment.status == AssessmentStatus.CANCELLED.value:
        logger.info(f"Assessment {assessment_id} was cancelled before run.")
        return

    target_result = await db.execute(select(Target).where(Target.id == assessment.target_id))
    target = target_result.scalar_one_or_none()
    if not target:
        assessment.status = AssessmentStatus.FAILED.value
        assessment.error_message = "Target not found"
        await db.commit()
        return

    # Pre-execution TargetScopeValidator Gate: verify all 7 security checks
    try:
        validator = TargetScopeValidator()
        starter_user = None
        if assessment.started_by:
            u_res = await db.execute(select(User).where(User.id == assessment.started_by))
            starter_user = u_res.scalar_one_or_none()
        if not starter_user:
            starter_user = {"id": "system", "email": "system@sentinel.internal", "role": "ADMIN"}

        validator.validate(
            target=target,
            user=starter_user,
            assessment_mode=assessment.profile,
            target_url=target.base_url,
        )
    except TargetScopeValidationError as e:
        assessment.status = AssessmentStatus.FAILED.value
        assessment.error_message = f"Pre-execution TargetScopeValidator gate failed: {str(e)}"
        await db.commit()
        return

    # Initialize Scope Guard from target database record
    try:
        guard = ScopeGuard(
            allowed_domains=target.allowed_domains,
            url_prefixes=target.url_prefixes,
            excluded_paths=target.excluded_paths,
            authorization_confirmed=target.authorization_confirmed,
            strict_mode=settings.STRICT_SCOPE_ENFORCEMENT
        )
        # Pre-validate target URL
        guard.validate_url(target.target_url)
    except ScopeViolationError as e:
        assessment.status = AssessmentStatus.FAILED.value
        assessment.error_message = f"Scope Guard check failed: {str(e)}"
        await db.commit()
        return

    # Update status to INITIALIZING
    assessment.status = AssessmentStatus.INITIALIZING.value
    if not assessment.started_at:
        assessment.started_at = datetime.utcnow()
    await db.commit()

    async def progress_callback(new_status: AssessmentStatus):
        assessment.status = new_status.value
        audit_progress = AuditLog(
            action=f"STAGE_CHANGED_TO_{new_status.value}",
            target_id=target.id,
            assessment_id=assessment.id,
            details={"status": new_status.value}
        )
        db.add(audit_progress)
        await db.commit()

    try:
        profile_enum = AssessmentProfile(assessment.profile)
        orchestrator = AssessmentOrchestrator(
            scope_guard=guard,
            profile=profile_enum,
            timeout=float(settings.REQUEST_TIMEOUT_SECONDS),
            user_agent=settings.DEFAULT_USER_AGENT
        )

        # Execute assessment
        exec_result = await orchestrator.execute(
            target.target_url, 
            progress_callback=progress_callback
        )

        findings_list = exec_result.get("findings", [])
        discovered_surface = exec_result.get("discovered_surface", {})
        discovered_endpoints = exec_result.get("discovered_endpoints", [])

        # Persist discovered endpoints into database
        for ep in discovered_endpoints:
            ep_url = getattr(ep, "url", None) or (ep.get("url") if isinstance(ep, dict) else None)
            if not ep_url:
                continue
            ep_method = getattr(ep, "method", None) or (ep.get("method") if isinstance(ep, dict) else "GET")
            ep_source = getattr(ep, "source", None) or (ep.get("source") if isinstance(ep, dict) else "crawler")
            ep_params = getattr(ep, "parameters", None) or (ep.get("parameters") if isinstance(ep, dict) else {})
            ep_auth_req = getattr(ep, "authentication_required", None) or (ep.get("authentication_required") if isinstance(ep, dict) else False)
            ep_content_type = getattr(ep, "content_type", None) or (ep.get("content_type") if isinstance(ep, dict) else "text/html")
            ep_status_code = getattr(ep, "status_code", None) or (ep.get("status_code") if isinstance(ep, dict) else 200)
            ep_discovered_at = getattr(ep, "discovered_at", None) or (ep.get("discovered_at") if isinstance(ep, dict) else datetime.utcnow())

            # Query existing endpoint for deduplication
            existing_ep_q = await db.execute(
                select(Endpoint).where(
                    Endpoint.target_id == target.id,
                    Endpoint.url == ep_url,
                    Endpoint.http_method == ep_method.upper()
                )
            )
            existing_ep = existing_ep_q.scalar_one_or_none()
            if not existing_ep:
                new_ep_row = Endpoint(
                    target_id=target.id,
                    url=ep_url,
                    http_method=ep_method.upper(),
                    source=str(ep_source),
                    parameters=ep_params or {},
                    authentication_required=bool(ep_auth_req),
                    content_type=str(ep_content_type)[:255] if ep_content_type else "text/html",
                    status_code=int(ep_status_code) if ep_status_code else 200,
                    discovered_at=ep_discovered_at,
                )
                db.add(new_ep_row)
            else:
                # Update attributes
                if ep_params:
                    existing_ep.parameters = ep_params
                existing_ep.status_code = int(ep_status_code) if ep_status_code else existing_ep.status_code
                existing_ep.content_type = str(ep_content_type)[:255] if ep_content_type else existing_ep.content_type
                existing_ep.authentication_required = bool(ep_auth_req)

        # Persist findings into database
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0}

        for f in findings_list:
            sev_key = f.severity.value.lower()
            if sev_key == "informational":
                sev_key = "info"
            counts[sev_key] = counts.get(sev_key, 0) + 1
            counts["total"] += 1

            evidence_dict = None
            if f.evidence:
                if hasattr(f.evidence, "model_dump"):
                    evidence_dict = f.evidence.model_dump(mode="json")
                elif hasattr(f.evidence, "dict"):
                    evidence_dict = f.evidence.dict()

            verification_dict = None
            if f.verification:
                if hasattr(f.verification, "model_dump"):
                    verification_dict = f.verification.model_dump(mode="json")
                elif hasattr(f.verification, "dict"):
                    verification_dict = f.verification.dict()

            validation_dict = None
            if hasattr(f, "validation_result") and f.validation_result:
                if hasattr(f.validation_result, "model_dump"):
                    validation_dict = f.validation_result.model_dump(mode="json")
                elif hasattr(f.validation_result, "dict"):
                    validation_dict = f.validation_result.dict()

            finding_row = Finding(
                assessment_id=assessment.id,
                title=f.title,
                description=f.description,
                owasp_category=f.owasp_category.value if hasattr(f.owasp_category, "value") else str(f.owasp_category),
                rule_id=getattr(f, "rule_id", None),
                asvs_control=getattr(f, "asvs_control", None),
                cvss_score=f.cvss_score,
                cvss_vector=f.cvss_vector,
                severity=f.severity.value,
                confidence=f.confidence.value if hasattr(f, "confidence") and hasattr(f.confidence, "value") else (getattr(f, "confidence", None) or "HIGH"),
                status=f.status.value,
                remediation_status=f.remediation_status.value,
                affected_endpoint=f.affected_endpoint,
                evidence=evidence_dict,
                verification=verification_dict,
                validation=validation_dict,
                remediation_advice=f.remediation_advice,
                remediation_code_snippet=f.remediation_code_snippet
            )
            db.add(finding_row)

        # Complete assessment
        assessment.status = AssessmentStatus.COMPLETED.value
        assessment.completed_at = datetime.utcnow()
        assessment.surface_data = discovered_surface
        assessment.findings_count = counts

        audit = AuditLog(
            action="ASSESSMENT_COMPLETED",
            target_id=target.id,
            assessment_id=assessment.id,
            details={"counts": counts, "status": assessment.status}
        )
        db.add(audit)
        await db.commit()

    except Exception as e:
        logger.exception(f"Unhandled exception during assessment {assessment_id}")
        await db.rollback()
        try:
            res_err = await db.execute(select(Assessment).where(Assessment.id == assessment_id))
            failed_item = res_err.scalar_one_or_none()
            if failed_item:
                failed_item.status = AssessmentStatus.FAILED.value
                failed_item.completed_at = datetime.utcnow()
                failed_item.error_message = f"Assessment failed: {str(e)}"
                await db.commit()
        except Exception:
            pass


def dispatch_assessment(assessment_id: str):
    """Dispatches background assessment task."""
    if settings.USE_CELERY:
        try:
            from backend.app.workers.celery_app import run_celery_assessment
            run_celery_assessment.delay(assessment_id)
            return
        except Exception as e:
            logger.warning(f"Failed to dispatch to Celery, falling back to asyncio: {e}")

    # Asyncio background task
    asyncio.create_task(run_assessment_pipeline(assessment_id))

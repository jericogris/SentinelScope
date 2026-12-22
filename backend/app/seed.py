"""
SentinelScope Seed / Demo Data Generator
Populates demo users, projects, targets, endpoints, assessments, findings, evidence, retests, and audit trails.
Enforces all security rules:
- Bcrypt hashed passwords (never raw)
- Evidence redaction (tokens & cookies sanitized)
- Scope authorization (no arbitrary internet targets)
- Complete audit trail
"""
import asyncio
import logging
from datetime import datetime, timezone
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from backend.app.core.database import AsyncSessionLocal, init_db
from backend.app.models.user import User
from backend.app.models.project import Project
from backend.app.models.target import Target
from backend.app.models.endpoint import Endpoint
from backend.app.models.assessment import Assessment
from backend.app.models.finding import Finding
from backend.app.models.evidence import Evidence
from backend.app.models.retest import Retest
from backend.app.models.audit_log import AuditLog
from backend.app.core.security import hash_password, sanitize_evidence_data
from shared.enums import (
    UserRole,
    EnvironmentType,
    TargetAuthorizationStatus,
    EndpointSource,
    SeverityLevel,
    FindingConfidence,
    FindingStatus,
    RemediationStatus,
    AssessmentStatus,
    AssessmentProfile,
    OWASPCategory,
    EvidenceType,
)

logger = logging.getLogger("sentinelscope.seed")
logging.basicConfig(level=logging.INFO)


async def seed_demo_data(db: AsyncSession) -> dict:
    """Populates realistic, security-compliant demo data."""
    # Check if admin already exists
    existing_admin = await db.execute(select(User).where(User.email == "admin@sentinelscope.internal"))
    if existing_admin.scalar_one_or_none():
        logger.info("Demo data already seeded; skipping duplicate insertion.")
        return {"status": "already_seeded"}

    logger.info("Seeding SentinelScope demo dataset...")
    now = datetime.now(timezone.utc)

    # 1. Users (Passwords hashed via bcrypt - NEVER store raw passwords)
    admin_user = User(
        name="Security Administrator",
        email="admin@sentinelscope.internal",
        role=UserRole.ADMIN.value,
        password_hash=hash_password("SentinelAdminSecret!2026"),
        created_at=now,
    )
    auditor_user = User(
        name="Lead AppSec Auditor",
        email="auditor@sentinelscope.internal",
        role=UserRole.AUDITOR.value,
        password_hash=hash_password("SentinelAuditorSecret!2026"),
        created_at=now,
    )
    dev_user = User(
        name="Core Platform Developer",
        email="developer@sentinelscope.internal",
        role=UserRole.DEVELOPER.value,
        password_hash=hash_password("SentinelDevSecret!2026"),
        created_at=now,
    )
    db.add_all([admin_user, auditor_user, dev_user])
    await db.flush()

    # 2. Projects
    project_acme = Project(
        name="Acme Corp Web Security Assessment",
        description="Quarterly automated blackbox penetration audit for Acme customer-facing portals.",
        owner_id=admin_user.id,
        created_at=now,
    )
    project_fintech = Project(
        name="Internal Fintech Microservices",
        description="Microservice API security posture, authorization boundaries, and SSL auditing.",
        owner_id=dev_user.id,
        created_at=now,
    )
    db.add_all([project_acme, project_fintech])
    await db.flush()

    # 3. Targets (Strictly scoped - no arbitrary internet targets)
    target_acme = Target(
        name="Acme Customer Portal",
        base_url="https://app.acme-corp.internal",
        project_id=project_acme.id,
        environment=EnvironmentType.STAGING.value,
        authorization_status=TargetAuthorizationStatus.AUTHORIZED.value,
        allowed_domains=["app.acme-corp.internal", "*.acme-corp.internal"],
        url_prefixes=["https://app.acme-corp.internal/v1"],
        excluded_paths=["/logout", "/signout", "/delete-account", "/admin/wipe"],
        authorization_contact="security@acme-corp.internal",
        authorization_confirmed=True,
        created_at=now,
        updated_at=now,
    )
    target_fintech = Target(
        name="Fintech Payment Core API",
        base_url="https://api.payment.fintech-secure.internal",
        project_id=project_fintech.id,
        environment=EnvironmentType.PRODUCTION.value,
        authorization_status=TargetAuthorizationStatus.AUTHORIZED.value,
        allowed_domains=["api.payment.fintech-secure.internal"],
        url_prefixes=["https://api.payment.fintech-secure.internal/api"],
        excluded_paths=["/logout"],
        authorization_contact="secops@fintech-secure.internal",
        authorization_confirmed=True,
        created_at=now,
        updated_at=now,
    )
    db.add_all([target_acme, target_fintech])
    await db.flush()

    # 4. Endpoints
    ep_login = Endpoint(
        target_id=target_acme.id,
        url="https://app.acme-corp.internal/login",
        http_method="GET",
        source=EndpointSource.CRAWLER.value,
        authentication_required=False,
        discovered_at=now,
    )
    ep_token = Endpoint(
        target_id=target_acme.id,
        url="https://app.acme-corp.internal/api/v1/auth/token",
        http_method="POST",
        source=EndpointSource.OPENAPI.value,
        authentication_required=False,
        discovered_at=now,
    )
    ep_dashboard = Endpoint(
        target_id=target_acme.id,
        url="https://app.acme-corp.internal/dashboard",
        http_method="GET",
        source=EndpointSource.CRAWLER.value,
        authentication_required=True,
        discovered_at=now,
    )
    ep_transfer = Endpoint(
        target_id=target_fintech.id,
        url="https://api.payment.fintech-secure.internal/api/v2/transfer",
        http_method="POST",
        source=EndpointSource.OPENAPI.value,
        authentication_required=True,
        discovered_at=now,
    )
    db.add_all([ep_login, ep_token, ep_dashboard, ep_transfer])
    await db.flush()

    # 5. Assessments
    assessment_completed = Assessment(
        target_id=target_acme.id,
        project_id=project_acme.id,
        status=AssessmentStatus.COMPLETED.value,
        profile=AssessmentProfile.FULL_AUDIT.value,
        started_at=now,
        completed_at=now,
        configuration={
            "profile": "FULL_AUDIT",
            "crawl_depth": 3,
            "max_requests": 50,
            "rate_limit_rps": 5,
        },
        findings_count={"critical": 0, "high": 1, "medium": 1, "low": 1, "info": 0, "total": 3},
        surface_data={"crawled_urls": 15, "forms_detected": 2, "apis_cataloged": 4},
        created_at=now,
        updated_at=now,
    )
    assessment_running = Assessment(
        target_id=target_fintech.id,
        project_id=project_fintech.id,
        status=AssessmentStatus.RUNNING.value,
        profile=AssessmentProfile.HEADERS_AND_SSL.value,
        started_at=now,
        completed_at=None,
        configuration={
            "profile": "HEADERS_AND_SSL",
            "check_tls": True,
            "check_hsts": True,
        },
        findings_count={"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0},
        created_at=now,
        updated_at=now,
    )
    db.add_all([assessment_completed, assessment_running])
    await db.flush()

    # 6. Findings
    f_cors = Finding(
        assessment_id=assessment_completed.id,
        title="Insecure CORS Policy Allowing Arbitrary Origin with Credentials",
        description="The API server reflects the client-supplied Origin header in Access-Control-Allow-Origin while setting Access-Control-Allow-Credentials to true, allowing unauthorized cross-origin data exfiltration.",
        severity=SeverityLevel.HIGH.value,
        confidence=FindingConfidence.CONFIRMED.value,
        category=OWASPCategory.A01_BROKEN_ACCESS_CONTROL.value,
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
        status=FindingStatus.CONFIRMED_FINDING.value,
        remediation="Whitelist authorized origin domains explicitly rather than reflecting client headers. Do not enable credentials when wildcard or untrusted origins are allowed.",
        remediation_status=RemediationStatus.IN_REMEDIATION.value,
        affected_endpoint="https://app.acme-corp.internal/api/v1/auth/token",
        remediation_code_snippet='// Express.js CORS whitelist:\nconst whitelist = ["https://app.acme-corp.internal"];\napp.use(cors({ origin: whitelist, credentials: true }));',
        created_at=now,
        updated_at=now,
    )
    f_csp = Finding(
        assessment_id=assessment_completed.id,
        title="Missing Content-Security-Policy (CSP) Header",
        description="The HTTP response does not include a Content-Security-Policy header. Modern web browsers use CSP to prevent Cross-Site Scripting (XSS) and data injection attacks.",
        severity=SeverityLevel.MEDIUM.value,
        confidence=FindingConfidence.CONFIRMED.value,
        category=OWASPCategory.A05_SECURITY_MISCONFIGURATION.value,
        cvss_score=6.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        status=FindingStatus.CONFIRMED_FINDING.value,
        remediation="Deploy a strict Content-Security-Policy header enforcing default-src 'self' and disallowing unsafe inline scripts.",
        remediation_status=RemediationStatus.RESOLVED.value,
        affected_endpoint="https://app.acme-corp.internal/login",
        remediation_code_snippet="add_header Content-Security-Policy \"default-src 'self'; script-src 'self';\" always;",
        created_at=now,
        updated_at=now,
    )
    f_cookie = Finding(
        assessment_id=assessment_completed.id,
        title="Session Cookie Lacks Secure and HttpOnly Attributes",
        description="The 'session_id' cookie is set without HttpOnly and SameSite attributes, exposing session tokens to client-side JavaScript access.",
        severity=SeverityLevel.LOW.value,
        confidence=FindingConfidence.CONFIRMED.value,
        category=OWASPCategory.A07_IDENTIFICATION_AUTH_FAILURES.value,
        cvss_score=3.7,
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        status=FindingStatus.CONFIRMED_FINDING.value,
        remediation="Add HttpOnly, Secure, and SameSite=Lax flags to all Set-Cookie directives.",
        remediation_status=RemediationStatus.OPEN.value,
        affected_endpoint="https://app.acme-corp.internal/login",
        created_at=now,
        updated_at=now,
    )
    db.add_all([f_cors, f_csp, f_cookie])
    await db.flush()

    # 7. Evidence (Demonstrating sensitive credentials redaction!)
    raw_cors_headers = {
        "Host": "app.acme-corp.internal",
        "Authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.sensitive-admin-token",
        "Cookie": "session_id=secret-session-98765; auth_token=super-secret-user-key",
        "Origin": "https://attacker.evil.com",
    }
    # Sanitize evidence payload before storing:
    sanitized_cors_data = sanitize_evidence_data({
        "request_headers": raw_cors_headers,
        "response_headers": {
            "Access-Control-Allow-Origin": "https://attacker.evil.com",
            "Access-Control-Allow-Credentials": "true",
            "Content-Type": "application/json",
        },
        "response_status": 200,
    })

    ev_cors = Evidence(
        finding_id=f_cors.id,
        type=EvidenceType.HTTP_TRAFFIC.value,
        description="Captured HTTP preflight request demonstrating credentialed origin reflection.",
        sanitized_data=sanitized_cors_data,
        request_reference="OPTIONS /api/v1/auth/token HTTP/1.1\nOrigin: https://attacker.evil.com",
        response_reference="HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://attacker.evil.com\nAccess-Control-Allow-Credentials: true",
        created_at=now,
    )
    ev_csp = Evidence(
        finding_id=f_csp.id,
        type=EvidenceType.HEADER_DIFF.value,
        description="HTTP response header audit showing absence of Content-Security-Policy.",
        sanitized_data={
            "missing_headers": ["Content-Security-Policy"],
            "present_headers": ["Server", "Date", "Content-Type"],
        },
        created_at=now,
    )
    db.add_all([ev_cors, ev_csp])
    await db.flush()

    # 8. Retests (Verification tracking)
    retest_csp = Retest(
        finding_id=f_csp.id,
        previous_status=RemediationStatus.OPEN.value,
        current_status=RemediationStatus.RESOLVED.value,
        notes="Automated retest verified that Nginx reverse proxy now emits 'Content-Security-Policy: default-src self'. Vulnerability closed.",
        tested_at=now,
    )
    db.add(retest_csp)
    await db.flush()

    # 9. Audit Logs (Complete immutable audit trail)
    audit_logs = [
        AuditLog(
            user_id=admin_user.id,
            action="SYSTEM_INIT_SEED",
            target="SentinelScope Platform",
            actor="admin@sentinelscope.internal",
            details={"version": "1.0.0", "entities_seeded": 9},
            timestamp=now,
        ),
        AuditLog(
            user_id=admin_user.id,
            action="PROJECT_CREATED",
            target=project_acme.name,
            actor="admin@sentinelscope.internal",
            details={"project_id": project_acme.id},
            timestamp=now,
        ),
        AuditLog(
            user_id=admin_user.id,
            action="TARGET_REGISTERED",
            target=target_acme.name,
            target_id=target_acme.id,
            actor="security@acme-corp.internal",
            details={"allowed_domains": target_acme.allowed_domains},
            timestamp=now,
        ),
        AuditLog(
            user_id=admin_user.id,
            action="ASSESSMENT_STARTED",
            target=target_acme.name,
            target_id=target_acme.id,
            assessment_id=assessment_completed.id,
            actor="admin@sentinelscope.internal",
            details={"profile": "FULL_AUDIT"},
            timestamp=now,
        ),
        AuditLog(
            user_id=auditor_user.id,
            action="FINDING_RETEST_RECORDED",
            target=f_csp.title,
            assessment_id=assessment_completed.id,
            actor="auditor@sentinelscope.internal",
            details={"finding_id": f_csp.id, "current_status": "RESOLVED"},
            timestamp=now,
        ),
    ]
    db.add_all(audit_logs)
    await db.commit()

    logger.info("Successfully seeded demo data with 9 core entities and security safeguards!")
    return {
        "status": "success",
        "users": 3,
        "projects": 2,
        "targets": 2,
        "endpoints": 4,
        "assessments": 2,
        "findings": 3,
        "evidence": 2,
        "retests": 1,
        "audit_logs": len(audit_logs),
    }


async def main():
    await init_db()
    async with AsyncSessionLocal() as session:
        await seed_demo_data(session)


if __name__ == "__main__":
    asyncio.run(main())

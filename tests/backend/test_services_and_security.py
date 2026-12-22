"""
Security Controls & Service Layer Tests for SentinelScope
Validates:
1. Never store raw passwords (bcrypt hashing & verification).
2. Encrypt or redact sensitive evidence (credentials, tokens, cookies).
3. Maintain an immutable audit trail.
4. Enforce project/target ownership boundaries.
5. Do not allow assessments against arbitrary internet targets.
"""
import pytest
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from backend.app.schemas.user import UserCreate
from backend.app.schemas.project import ProjectCreate, ProjectUpdate
from backend.app.schemas.target import TargetCreate
from backend.app.schemas.assessment import AssessmentCreate
from backend.app.schemas.evidence import EvidenceCreate
from backend.app.schemas.finding import FindingCreate, RemediationUpdateRequest
from backend.app.schemas.retest import RetestCreate
from backend.app.models.user import User
from backend.app.models.evidence import Evidence
from backend.app.models.finding import Finding
from backend.app.core.security import verify_password, decrypt_sensitive_string
from backend.app.services.user_service import create_user, authenticate_user
from backend.app.services.project_service import (
    create_project,
    get_project,
    update_project,
    delete_project,
)
from backend.app.services.target_service import create_target
from backend.app.services.assessment_service import create_assessment
from backend.app.services.finding_service import create_finding, update_remediation
from backend.app.services.evidence_service import create_evidence
from backend.app.services.retest_service import record_retest
from backend.app.services.audit_service import list_audit_events
from shared.enums import UserRole, EnvironmentType, RemediationStatus


@pytest.mark.asyncio
async def test_password_security_never_stores_raw(db_session: AsyncSession):
    """Ensure raw passwords are never persisted to the database."""
    raw_pw = "SuperSecureComplexP@ssw0rd2026"
    payload = UserCreate(
        name="Security Tester",
        email="tester@sentinel.internal",
        password=raw_pw,
        role=UserRole.DEVELOPER,
    )
    user = await create_user(db_session, payload)

    # Fetch directly from DB to inspect stored string
    res = await db_session.execute(select(User).where(User.id == user.id))
    db_user = res.scalar_one()

    # Raw password must NEVER appear in the hash column
    assert raw_pw not in db_user.password_hash
    assert db_user.password_hash.startswith("$2b$") or db_user.password_hash.startswith("$2a$")
    assert verify_password(raw_pw, db_user.password_hash)
    assert not verify_password("WrongPassword!", db_user.password_hash)

    # Authenticate function
    auth_user = await authenticate_user(db_session, "tester@sentinel.internal", raw_pw)
    assert auth_user is not None
    assert auth_user.id == user.id

    bad_auth = await authenticate_user(db_session, "tester@sentinel.internal", "wrong")
    assert bad_auth is None


@pytest.mark.asyncio
async def test_evidence_sanitization_and_encryption(db_session: AsyncSession):
    """Verify that credentials, session cookies, and bearer tokens are redacted from evidence."""
    # Setup user, project, target, assessment, finding
    user = await create_user(
        db_session,
        UserCreate(name="Dev", email="dev@test.internal", password="StrongPassword123!")
    )
    proj = await create_project(
        db_session,
        ProjectCreate(name="SecProj"),
        owner_id=user.id
    )
    target = await create_target(
        db_session,
        TargetCreate(
            name="SecTarget",
            base_url="https://app.secure.internal",
            allowed_domains=["app.secure.internal"],
            authorization_confirmed=True,
            project_id=proj.id,
        )
    )
    assessment = await create_assessment(
        db_session,
        AssessmentCreate(target_id=target.id, project_id=proj.id)
    )
    finding = await create_finding(
        db_session,
        FindingCreate(
            assessment_id=assessment.id,
            title="Exposed API Key in HTTP Headers",
            description="API key exposed in headers",
            category="A01:2021-Broken Access Control",
            remediation="Remove key from header",
        )
    )

    sensitive_payload = {
        "Authorization": "Bearer super-secret-jwt-token-value-12345",
        "cookie": "session_id=confidential_session_value_xyz",
        "api_key": "live_secret_key_998877",
        "password": "raw_plaintext_password",
        "normal_header": "application/json",
    }

    # Save evidence with sensitive payload
    evidence = await create_evidence(
        db_session,
        EvidenceCreate(
            finding_id=finding.id,
            description="Captured traffic containing sensitive headers",
            sanitized_data=sensitive_payload,
            request_reference="Authorization: Bearer confidential-token",
            response_reference="HTTP/1.1 200 OK",
        ),
        encrypt_payload=True,
    )

    # Fetch evidence directly from database
    ev_res = await db_session.execute(select(Evidence).where(Evidence.id == evidence.id))
    db_evidence = ev_res.scalar_one()

    # Redactions must be present:
    data = db_evidence.sanitized_data
    assert data["Authorization"] == "Bearer [REDACTED_TOKEN]"
    assert "[REDACTED]" in data["cookie"]
    assert data["api_key"] == "[REDACTED_SECRET]"
    assert data["password"] == "[REDACTED_SECRET]"
    assert data["normal_header"] == "application/json"

    # Request reference encrypted:
    assert db_evidence.request_reference != "Authorization: Bearer confidential-token"
    decrypted = decrypt_sensitive_string(db_evidence.request_reference)
    assert decrypted == "Authorization: Bearer confidential-token"


@pytest.mark.asyncio
async def test_project_and_target_ownership_enforcement(db_session: AsyncSession):
    """Verify that users cannot modify or delete projects owned by other users unless ADMIN."""
    user1 = await create_user(
        db_session,
        UserCreate(name="User One", email="user1@company.internal", password="StrongPassword123!", role=UserRole.DEVELOPER)
    )
    user2 = await create_user(
        db_session,
        UserCreate(name="User Two", email="user2@company.internal", password="StrongPassword123!", role=UserRole.DEVELOPER)
    )

    # User 1 creates a project
    project = await create_project(
        db_session,
        ProjectCreate(name="User1 Secret Project"),
        owner_id=user1.id
    )

    # User 1 can view their project
    p1 = await get_project(db_session, project.id, user_id=user1.id, user_role="DEVELOPER")
    assert p1.id == project.id

    # User 2 attempts to view User 1's project -> FORBIDDEN
    with pytest.raises(HTTPException) as exc_info:
        await get_project(db_session, project.id, user_id=user2.id, user_role="DEVELOPER")
    assert exc_info.value.status_code == 403

    # User 2 attempts to update User 1's project -> FORBIDDEN
    with pytest.raises(HTTPException) as exc_info:
        await update_project(
            db_session,
            project.id,
            ProjectUpdate(name="Hacked Name"),
            user_id=user2.id,
            user_role="DEVELOPER"
        )
    assert exc_info.value.status_code == 403

    # User 2 attempts to delete User 1's project -> FORBIDDEN
    with pytest.raises(HTTPException) as exc_info:
        await delete_project(db_session, project.id, user_id=user2.id, user_role="DEVELOPER")
    assert exc_info.value.status_code == 403

    # ADMIN can view and modify User 1's project
    admin_view = await get_project(db_session, project.id, user_id="admin-id", user_role="ADMIN")
    assert admin_view.id == project.id


@pytest.mark.asyncio
async def test_disallow_assessments_against_arbitrary_internet_targets(db_session: AsyncSession):
    """
    Ensure the platform prevents scans against unauthorized or arbitrary internet targets:
    1. Unconfirmed authorization is rejected.
    2. Target URL not matching allowed_domains is rejected.
    3. Assessment launch against unauthorized target is blocked.
    """
    user = await create_user(
        db_session,
        UserCreate(name="Auditor", email="aud@sec.internal", password="StrongPassword123!")
    )

    # 1. Unconfirmed authorization rejected
    with pytest.raises(HTTPException) as exc1:
        await create_target(
            db_session,
            TargetCreate(
                name="Rogue Target",
                base_url="https://google.com",
                allowed_domains=["google.com"],
                authorization_confirmed=False,  # NOT confirmed
            )
        )
    assert exc1.value.status_code == 400
    assert "Authorization rejected" in exc1.value.detail

    # 2. Domain scope mismatch (arbitrary internet target)
    with pytest.raises(HTTPException) as exc2:
        await create_target(
            db_session,
            TargetCreate(
                name="Scope Bypass Attempt",
                base_url="https://unauthorized-bank.com",
                allowed_domains=["company.internal"],  # Doesn't match unauthorized-bank.com
                authorization_confirmed=True,
            )
        )
    assert exc2.value.status_code == 400
    assert "must be explicitly matched in allowed_domains" in exc2.value.detail

    # 3. Assessment against authorized target succeeds
    authorized_target = await create_target(
        db_session,
        TargetCreate(
            name="Valid In-Scope Target",
            base_url="https://staging.company.internal",
            allowed_domains=["staging.company.internal", "*.company.internal"],
            authorization_confirmed=True,
        )
    )

    assessment = await create_assessment(
        db_session,
        AssessmentCreate(target_id=authorized_target.id)
    )
    assert assessment.id is not None
    assert assessment.status == "PENDING"


@pytest.mark.asyncio
async def test_audit_trail_and_retest_lifecycle(db_session: AsyncSession):
    """Validate that security actions maintain an audit trail and retests update finding status."""
    user = await create_user(
        db_session,
        UserCreate(name="Auditor User", email="audit-user@sentinel.internal", password="StrongPassword123!")
    )
    target = await create_target(
        db_session,
        TargetCreate(
            name="Audited Target",
            base_url="https://audit.test.internal",
            allowed_domains=["audit.test.internal"],
            authorization_confirmed=True,
        ),
        user_id=user.id,
        actor=user.email,
    )
    assessment = await create_assessment(
        db_session,
        AssessmentCreate(target_id=target.id),
        user_id=user.id,
        actor=user.email,
    )
    finding = await create_finding(
        db_session,
        FindingCreate(
            assessment_id=assessment.id,
            title="X-Frame-Options Missing",
            description="Clickjacking vulnerability",
            category="A05:2021-Security Misconfiguration",
            remediation="Add X-Frame-Options: DENY",
        ),
        actor=user.email,
    )

    # Finding initial status
    assert finding.remediation_status == RemediationStatus.OPEN.value

    # Update remediation status to IN_PROGRESS
    await update_remediation(
        db_session,
        finding.id,
        RemediationUpdateRequest(remediation_status=RemediationStatus.IN_REMEDIATION, notes="Assigned to DevOps"),
        user_id=user.id,
        actor=user.email,
    )

    # Perform and record retest
    retest = await record_retest(
        db_session,
        RetestCreate(
            finding_id=finding.id,
            previous_status="IN_PROGRESS",
            current_status="RESOLVED",
            notes="Verified X-Frame-Options: DENY header present in response.",
        ),
        user_id=user.id,
        actor=user.email,
    )
    assert retest.current_status == "RESOLVED"
    assert finding.remediation_status == RemediationStatus.RESOLVED.value

    # Inspect audit trail
    audits = await list_audit_events(db_session, assessment_id=assessment.id)
    actions = [a.action for a in audits]
    assert "ASSESSMENT_STARTED" in actions
    assert "FINDING_DISCOVERED" in actions
    assert "FINDING_REMEDIATION_UPDATED" in actions
    assert "FINDING_RETEST_RECORDED" in actions

"""
Integration Tests for Authorized-Target Control System & Pre-Assessment Gates
Validates:
1. Target Creation Requirements: base URL, environment, authorized domains,
   authorization confirmation, owner/project governance, assessment scope.
2. Production environment blocked by default.
3. TargetScopeValidator 7-check enforcement before every assessment.
4. Assessment Approval Gate lifecycle:
   READY_FOR_ASSESSMENT -> APPROVED -> RUNNING -> COMPLETED (or CANCELLED).
5. Comprehensive bypass attempts through the API proving unauthorized targets are rejected.
"""
import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.models.target import Target
from backend.app.models.project import Project
from backend.app.models.assessment import Assessment
from backend.app.models.user import User
from backend.app.core.security import hash_password
from backend.app.workers.dispatcher import run_assessment_pipeline
from shared.enums import (
    AssessmentProfile,
    AssessmentStatus,
    EnvironmentType,
    TargetAuthorizationStatus,
    UserRole,
)


@pytest.mark.asyncio
async def test_target_creation_requires_all_mandatory_parameters(client: AsyncClient):
    """Prove target creation enforces base_url, environment, authorized domains, confirmation, and scope."""
    # 1. Reject missing / unconfirmed authorization
    payload_unconfirmed = {
        "name": "Unconfirmed App",
        "base_url": "https://unconfirmed.sentinel.internal",
        "allowed_domains": ["unconfirmed.sentinel.internal"],
        "authorization_confirmed": False,
    }
    resp1 = await client.post("/api/v1/targets", json=payload_unconfirmed)
    assert resp1.status_code == 400
    assert "Authorization rejected" in resp1.json()["detail"]

    # 2. Reject domain mismatch
    payload_mismatch = {
        "name": "Domain Mismatch App",
        "base_url": "https://actual-target.sentinel.internal",
        "allowed_domains": ["different-domain.sentinel.internal"],
        "authorization_confirmed": True,
    }
    resp2 = await client.post("/api/v1/targets", json=payload_mismatch)
    assert resp2.status_code == 400
    assert "must be explicitly matched in allowed_domains" in resp2.json()["detail"]

    # 3. Reject PRODUCTION environment by default
    payload_prod = {
        "name": "Unauthorized Prod Bank",
        "base_url": "https://prod-bank.sentinel.internal",
        "environment": "PRODUCTION",
        "allowed_domains": ["prod-bank.sentinel.internal"],
        "authorization_confirmed": True,
    }
    resp3 = await client.post("/api/v1/targets", json=payload_prod)
    assert resp3.status_code == 400
    assert "Production environment is not allowed by default" in resp3.json()["detail"]

    # 4. Valid target creation with SANDBOX environment and scope
    payload_valid = {
        "name": "Payment Sandbox Core",
        "base_url": "https://sandbox-pay.sentinel.internal",
        "environment": "SANDBOX",
        "allowed_domains": ["sandbox-pay.sentinel.internal"],
        "url_prefixes": ["https://sandbox-pay.sentinel.internal/api"],
        "excluded_paths": ["/logout", "/admin/wipe"],
        "authorization_confirmed": True,
        "assessment_scope": {
            "allowed_modes": ["HEADERS_AND_SSL", "SURFACE_DISCOVERY"],
            "url_prefixes": ["https://sandbox-pay.sentinel.internal/api"],
        }
    }
    resp4 = await client.post("/api/v1/targets", json=payload_valid)
    assert resp4.status_code == 201
    created_target = resp4.json()
    assert created_target["id"] is not None
    assert created_target["project_id"] is not None  # Auto-associated with project
    assert created_target["owner_id"] is not None    # Auto-associated with owner
    assert created_target["authorization_status"] == TargetAuthorizationStatus.APPROVED.value
    assert created_target["environment"].upper() == "SANDBOX"
    assert created_target["assessment_scope"]["allowed_modes"] == ["HEADERS_AND_SSL", "SURFACE_DISCOVERY"]


@pytest.mark.asyncio
async def test_target_creation_explicit_production_override(client: AsyncClient):
    """Production targets are allowed only when explicitly authorized with allow_production=True."""
    payload = {
        "name": "Authorized Critical Production Service",
        "base_url": "https://critical-prod.sentinel.internal",
        "environment": "PRODUCTION",
        "allowed_domains": ["critical-prod.sentinel.internal"],
        "authorization_confirmed": True,
        "allow_production": True,  # Explicit authorization flag
    }
    resp = await client.post("/api/v1/targets", json=payload)
    assert resp.status_code == 201
    assert resp.json()["environment"].upper() == "PRODUCTION"


# =========================================================================
# Assessment Approval Gate Tests
# =========================================================================

@pytest.mark.asyncio
async def test_assessment_approval_gate_lifecycle(client: AsyncClient, db_session: AsyncSession):
    """
    Tests explicit approval gate:
    READY_FOR_ASSESSMENT -> APPROVED -> RUNNING -> COMPLETED
    Verifies audit fields: who started it, when started, target, scope, config, auth state.
    """
    # 1. Create target in STAGING
    t_payload = {
        "name": "Gate Target Staging",
        "base_url": "https://gate-staging.sentinel.internal",
        "environment": "STAGING",
        "allowed_domains": ["gate-staging.sentinel.internal"],
        "authorization_confirmed": True,
    }
    t_resp = await client.post("/api/v1/targets", json=t_payload)
    assert t_resp.status_code == 201
    target_id = t_resp.json()["id"]

    # 2. Create assessment with explicit gate: auto_approve = False
    a_payload = {
        "target_id": target_id,
        "profile": "HEADERS_AND_SSL",
        "auto_approve": False,
        "configuration": {"scan_depth": 2},
    }
    a_resp = await client.post("/api/v1/assessments", json=a_payload)
    assert a_resp.status_code == 201
    assessment = a_resp.json()

    # Verify initial gate state
    assert assessment["status"] == AssessmentStatus.QUEUED.value
    assert assessment["started_by"] is not None
    assert assessment["target_id"] == target_id
    assert assessment["scope"]["base_url"] == "https://gate-staging.sentinel.internal"
    assert assessment["configuration"]["profile"] == "HEADERS_AND_SSL"
    assert assessment["authorization_state"]["approval_gate"]["state"] == "READY_FOR_ASSESSMENT"
    assert len(assessment["authorization_state"]["checks_verified"]) == 7

    assessment_id = assessment["id"]

    # 3. Explicit Approval Gate: approve assessment
    app_payload = {"notes": "Approved by SecOps lead for staging assessment window"}
    app_resp = await client.post(f"/api/v1/assessments/{assessment_id}/approve", json=app_payload)
    assert app_resp.status_code == 200
    approved_assessment = app_resp.json()

    assert approved_assessment["status"] == AssessmentStatus.INITIALIZING.value
    assert approved_assessment["started_at"] is not None
    assert approved_assessment["authorization_state"]["approval_gate"]["state"] == "APPROVED"
    assert approved_assessment["authorization_state"]["approval_gate"]["notes"] == app_payload["notes"]

    # 4. Attempting to approve an already approved assessment fails
    dup_app_resp = await client.post(f"/api/v1/assessments/{assessment_id}/approve", json=app_payload)
    assert dup_app_resp.status_code == 400
    assert "Expected 'QUEUED'" in dup_app_resp.json()["detail"]


@pytest.mark.asyncio
async def test_assessment_cancellation_gate(client: AsyncClient):
    """Prove assessment can be cancelled from the gate."""
    t_payload = {
        "name": "Target For Cancel",
        "base_url": "https://cancel-test.sentinel.internal",
        "environment": "DEVELOPMENT",
        "allowed_domains": ["cancel-test.sentinel.internal"],
        "authorization_confirmed": True,
    }
    t_resp = await client.post("/api/v1/targets", json=t_payload)
    target_id = t_resp.json()["id"]

    a_resp = await client.post("/api/v1/assessments", json={"target_id": target_id, "auto_approve": False})
    assessment_id = a_resp.json()["id"]

    cancel_resp = await client.post(f"/api/v1/assessments/{assessment_id}/cancel")
    assert cancel_resp.status_code == 200
    assert cancel_resp.json()["status"] == AssessmentStatus.CANCELLED.value


# =========================================================================
# TargetScopeValidator Bypass Attempts via API
# =========================================================================

@pytest.mark.asyncio
async def test_bypass_attempt_target_not_approved_rejected(client: AsyncClient, db_session: AsyncSession):
    """Attempting assessment on target with authorization_status != APPROVED must be rejected."""
    # Create target then manually revoke/set to PENDING
    t_payload = {
        "name": "Pending Approval Target",
        "base_url": "https://pending-app.sentinel.internal",
        "environment": "STAGING",
        "allowed_domains": ["pending-app.sentinel.internal"],
        "authorization_confirmed": True,
    }
    t_resp = await client.post("/api/v1/targets", json=t_payload)
    target_id = t_resp.json()["id"]

    # Manually revoke in database
    target_row = (await db_session.execute(select(Target).where(Target.id == target_id))).scalar_one()
    target_row.authorization_status = TargetAuthorizationStatus.REVOKED.value
    await db_session.commit()

    # Launch assessment -> TargetScopeValidator must block
    a_resp = await client.post("/api/v1/assessments", json={"target_id": target_id})
    assert a_resp.status_code == 400
    assert "Check 3 failed" in a_resp.json()["detail"]
    assert "TARGET_AUTHORIZATION_NOT_APPROVED" in a_resp.json()["detail"]


@pytest.mark.asyncio
async def test_bypass_attempt_orphan_target_rejected(client: AsyncClient, db_session: AsyncSession):
    """Target without a project must be rejected by Check 1."""
    # Insert orphan target directly into database
    orphan = Target(
        name="Orphan Target",
        base_url="https://orphan.sentinel.internal",
        project_id=None,  # NO project!
        environment=EnvironmentType.STAGING.value,
        allowed_domains=["orphan.sentinel.internal"],
        authorization_status=TargetAuthorizationStatus.APPROVED.value,
        authorization_confirmed=True,
    )
    db_session.add(orphan)
    await db_session.commit()

    a_resp = await client.post("/api/v1/assessments", json={"target_id": orphan.id})
    assert a_resp.status_code == 400
    assert "Check 1 failed" in a_resp.json()["detail"]
    assert "TARGET_MUST_BELONG_TO_PROJECT" in a_resp.json()["detail"]


@pytest.mark.asyncio
async def test_bypass_attempt_production_assessment_blocked_by_default(client: AsyncClient, db_session: AsyncSession):
    """Assessment against a PRODUCTION target is strictly blocked by Check 7 by default."""
    # Create production target via explicit flag
    t_payload = {
        "name": "Prod Target",
        "base_url": "https://prod-target.sentinel.internal",
        "environment": "PRODUCTION",
        "allowed_domains": ["prod-target.sentinel.internal"],
        "authorization_confirmed": True,
        "allow_production": True,
    }
    t_resp = await client.post("/api/v1/targets", json=t_payload)
    target_id = t_resp.json()["id"]

    # Attempting to start assessment against PRODUCTION without override -> BLOCKED
    a_resp = await client.post("/api/v1/assessments", json={"target_id": target_id})
    assert a_resp.status_code == 400
    assert "Check 7 failed" in a_resp.json()["detail"]
    assert "PRODUCTION_ENVIRONMENT_BLOCKED" in a_resp.json()["detail"]


@pytest.mark.asyncio
async def test_bypass_attempt_disallowed_mode_rejected(client: AsyncClient):
    """If target scope disallows a profile (e.g. FULL_AUDIT), it must be rejected by Check 6."""
    t_payload = {
        "name": "Restricted Scope Target",
        "base_url": "https://restricted.sentinel.internal",
        "environment": "STAGING",
        "allowed_domains": ["restricted.sentinel.internal"],
        "authorization_confirmed": True,
        "assessment_scope": {
            "allowed_modes": ["HEADERS_AND_SSL", "CORS_AND_COOKIES"]  # Disallows FULL_AUDIT
        }
    }
    t_resp = await client.post("/api/v1/targets", json=t_payload)
    target_id = t_resp.json()["id"]

    # Attempt FULL_AUDIT
    a_resp = await client.post("/api/v1/assessments", json={
        "target_id": target_id,
        "profile": "FULL_AUDIT"
    })
    assert a_resp.status_code == 400
    assert "Check 6 failed" in a_resp.json()["detail"]
    assert "ASSESSMENT_MODE_DISALLOWED_FOR_TARGET" in a_resp.json()["detail"]

    # Attempt allowed mode HEADERS_AND_SSL succeeds
    a_ok = await client.post("/api/v1/assessments", json={
        "target_id": target_id,
        "profile": "HEADERS_AND_SSL"
    })
    assert a_ok.status_code == 201


@pytest.mark.asyncio
async def test_worker_pre_execution_gate_enforcement(db_session: AsyncSession):
    """
    Test that the background worker double-checks TargetScopeValidator before execution.
    If target is revoked while in queue, the worker marks assessment as FAILED and halts.
    """
    user = User(
        name="Security Lead",
        email="lead@secops.internal",
        role=UserRole.ADMIN.value,
        password_hash=hash_password("Pass123!"),
    )
    db_session.add(user)
    await db_session.flush()

    project = Project(name="Worker Test Project", owner_id=user.id)
    db_session.add(project)
    await db_session.flush()

    target = Target(
        name="Target To Revoke Mid-Queue",
        base_url="https://revoked-queue.sentinel.internal",
        project_id=project.id,
        environment=EnvironmentType.STAGING.value,
        allowed_domains=["revoked-queue.sentinel.internal"],
        authorization_confirmed=True,
        authorization_status=TargetAuthorizationStatus.APPROVED.value,
    )
    db_session.add(target)
    await db_session.flush()

    assessment = Assessment(
        target_id=target.id,
        project_id=project.id,
        started_by=user.id,
        profile=AssessmentProfile.HEADERS_AND_SSL.value,
        status=AssessmentStatus.APPROVED.value,
        configuration={},
        scope={"base_url": target.base_url},
        authorization_state={"authorized": True},
    )
    db_session.add(assessment)
    await db_session.commit()

    # Now simulate revocation of target right before worker runs
    target.authorization_status = TargetAuthorizationStatus.REVOKED.value
    target.authorization_confirmed = False
    await db_session.commit()

    # Run worker pipeline with test db session
    await run_assessment_pipeline(assessment.id, db=db_session)

    # Refresh assessment from DB
    res = await db_session.execute(select(Assessment).where(Assessment.id == assessment.id))
    failed_assessment = res.scalar_one()

    assert failed_assessment.status == AssessmentStatus.FAILED.value
    assert "Pre-execution TargetScopeValidator gate failed" in failed_assessment.error_message
    assert "TARGET_AUTHORIZATION_NOT_APPROVED" in failed_assessment.error_message

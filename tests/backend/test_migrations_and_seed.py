"""
Tests for SentinelScope Demo Seed Data and Migrations
"""
import pytest
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from backend.app.models.user import User
from backend.app.models.project import Project
from backend.app.models.target import Target
from backend.app.models.endpoint import Endpoint
from backend.app.models.assessment import Assessment
from backend.app.models.finding import Finding
from backend.app.models.evidence import Evidence
from backend.app.models.retest import Retest
from backend.app.models.audit_log import AuditLog
from backend.app.seed import seed_demo_data
from backend.app.core.security import verify_password


@pytest.mark.asyncio
async def test_seed_demo_data_creation_and_idempotency(db_session: AsyncSession):
    """Verifies that seed_demo_data populates all 9 core entities and is idempotent."""
    res1 = await seed_demo_data(db_session)
    assert res1["status"] == "success"
    assert res1["users"] == 3
    assert res1["projects"] == 2
    assert res1["targets"] == 2
    assert res1["endpoints"] == 4
    assert res1["assessments"] == 2
    assert res1["findings"] == 3
    assert res1["evidence"] == 2
    assert res1["retests"] == 1

    # Verify Admin User
    admin_res = await db_session.execute(select(User).where(User.email == "admin@sentinelscope.internal"))
    admin = admin_res.scalar_one_or_none()
    assert admin is not None
    assert admin.role == "ADMIN"
    assert verify_password("SentinelAdminSecret!2026", admin.password_hash)

    # Verify Projects
    projs = (await db_session.execute(select(Project))).scalars().all()
    assert len(projs) == 2

    # Verify Targets
    targets = (await db_session.execute(select(Target))).scalars().all()
    assert len(targets) == 2
    for t in targets:
        assert t.authorization_status == "AUTHORIZED"
        assert t.authorization_confirmed is True
        assert len(t.allowed_domains) > 0

    # Verify Endpoints
    endpoints = (await db_session.execute(select(Endpoint))).scalars().all()
    assert len(endpoints) == 4

    # Verify Assessments
    assessments = (await db_session.execute(select(Assessment))).scalars().all()
    assert len(assessments) == 2

    # Verify Findings
    findings = (await db_session.execute(select(Finding))).scalars().all()
    assert len(findings) == 3

    # Verify Evidence with redacted sensitive tokens
    evidence_list = (await db_session.execute(select(Evidence))).scalars().all()
    assert len(evidence_list) == 2
    for ev in evidence_list:
        data_str = str(ev.sanitized_data)
        assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.sensitive-admin-token" not in data_str
        assert "super-secret-user-key" not in data_str

    # Verify Retests
    retests = (await db_session.execute(select(Retest))).scalars().all()
    assert len(retests) == 1
    assert retests[0].current_status == "RESOLVED"

    # Verify Audit Logs
    audit_logs = (await db_session.execute(select(AuditLog))).scalars().all()
    assert len(audit_logs) >= 5

    # Run a second time to verify idempotency
    res2 = await seed_demo_data(db_session)
    assert res2["status"] == "already_seeded"

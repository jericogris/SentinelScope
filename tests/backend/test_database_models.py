"""
Tests for SentinelScope SQLAlchemy Models and Schema Relationships
Validates all 9 core entities:
User, Project, Target, Assessment, Endpoint, Finding, Evidence, Retest, AuditLog
"""
import pytest
from datetime import datetime, timezone
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from backend.app.models.user import User
from backend.app.models.project import Project
from backend.app.models.target import Target
from backend.app.models.assessment import Assessment
from backend.app.models.endpoint import Endpoint
from backend.app.models.finding import Finding
from backend.app.models.evidence import Evidence
from backend.app.models.retest import Retest
from backend.app.models.audit_log import AuditLog
from backend.app.core.security import hash_password, verify_password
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


@pytest.mark.asyncio
async def test_full_model_hierarchy_and_relationships(db_session: AsyncSession):
    now = datetime.now(timezone.utc)

    # 1. User
    user = User(
        name="Security Lead",
        email="lead@secops.internal",
        role=UserRole.ADMIN.value,
        password_hash=hash_password("SuperSecretPassword123!"),
        created_at=now,
    )
    db_session.add(user)
    await db_session.flush()

    assert user.id is not None
    assert verify_password("SuperSecretPassword123!", user.password_hash)
    assert not verify_password("WrongPassword", user.password_hash)
    assert "SuperSecretPassword123!" not in user.password_hash

    # 2. Project
    project = Project(
        name="Core Banking Audit",
        description="Comprehensive application security review",
        owner_id=user.id,
        created_at=now,
    )
    db_session.add(project)
    await db_session.flush()

    assert project.id is not None
    assert project.owner_id == user.id

    # 3. Target
    target = Target(
        project_id=project.id,
        name="Banking API",
        base_url="https://api.banking.internal",
        environment=EnvironmentType.STAGING.value,
        authorization_status=TargetAuthorizationStatus.AUTHORIZED.value,
        allowed_domains=["api.banking.internal", "*.banking.internal"],
        authorization_contact="sec@banking.internal",
        authorization_confirmed=True,
    )
    db_session.add(target)
    await db_session.flush()

    assert target.id is not None
    assert target.base_url == "https://api.banking.internal"
    assert target.target_url == "https://api.banking.internal"
    assert target.environment == "staging"
    assert target.authorization_status == "AUTHORIZED"

    # 4. Assessment
    assessment = Assessment(
        project_id=project.id,
        target_id=target.id,
        status=AssessmentStatus.PENDING.value,
        profile=AssessmentProfile.FULL_AUDIT.value,
        configuration={"timeout": 10, "max_depth": 3},
    )
    db_session.add(assessment)
    await db_session.flush()

    assert assessment.id is not None
    assert assessment.status == "PENDING"
    assert assessment.configuration["timeout"] == 10

    # 5. Endpoint
    endpoint = Endpoint(
        target_id=target.id,
        url="https://api.banking.internal/api/v1/accounts",
        http_method="GET",
        source=EndpointSource.CRAWLER.value,
        authentication_required=True,
    )
    db_session.add(endpoint)
    await db_session.flush()

    assert endpoint.id is not None
    assert endpoint.url == "https://api.banking.internal/api/v1/accounts"
    assert endpoint.http_method == "GET"
    assert endpoint.method == "GET"
    assert endpoint.authentication_required is True

    # 6. Finding
    finding = Finding(
        assessment_id=assessment.id,
        title="SQL Injection in Account ID Parameter",
        description="Raw SQL query concatenation detected on /accounts endpoint.",
        severity=SeverityLevel.CRITICAL.value,
        confidence=FindingConfidence.CONFIRMED.value,
        category=OWASPCategory.A03_INJECTION.value,
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        status=FindingStatus.CONFIRMED_FINDING.value,
        remediation="Use parameterized queries or ORM models instead of string formatting.",
        affected_endpoint=endpoint.url,
    )
    db_session.add(finding)
    await db_session.flush()

    assert finding.id is not None
    assert finding.cvss_score == 9.8
    assert finding.severity == "CRITICAL"
    assert finding.confidence == "CONFIRMED"
    assert finding.category == OWASPCategory.A03_INJECTION.value
    assert finding.owasp_category == OWASPCategory.A03_INJECTION.value
    assert finding.remediation == "Use parameterized queries or ORM models instead of string formatting."
    assert finding.remediation_advice == "Use parameterized queries or ORM models instead of string formatting."

    # 7. Evidence
    evidence = Evidence(
        finding_id=finding.id,
        type=EvidenceType.HTTP_TRAFFIC.value,
        description="SQL error emitted in response to quote injection",
        sanitized_data={
            "Authorization": "Bearer secret-token-1234",
            "Cookie": "session=sensitive-session-val",
            "payload": "' OR 1=1 --",
            "error_snippet": "syntax error at or near 'OR'",
        },
        screenshot_path="/var/evidence/sqli_proof.png",
        request_reference="GET /api/v1/accounts?id=' OR 1=1 -- HTTP/1.1",
        response_reference="HTTP/1.1 500 Internal Server Error\nsyntax error at or near 'OR'",
    )
    db_session.add(evidence)
    await db_session.flush()

    assert evidence.id is not None
    # Verify sensitive data redaction on persistence!
    assert evidence.sanitized_data["Authorization"] == "Bearer [REDACTED_TOKEN]"
    assert "[REDACTED]" in evidence.sanitized_data["Cookie"]
    assert evidence.sanitized_data["payload"] == "' OR 1=1 --"

    # 8. Retest
    retest = Retest(
        finding_id=finding.id,
        previous_status=RemediationStatus.OPEN.value,
        current_status=RemediationStatus.RESOLVED.value,
        notes="Code fix verified in commit abc1234",
    )
    db_session.add(retest)
    await db_session.flush()

    assert retest.id is not None
    assert retest.previous_status == "OPEN"
    assert retest.current_status == "RESOLVED"

    # 9. AuditLog
    audit_log = AuditLog(
        user_id=user.id,
        action="TARGET_AUDIT_EXEC",
        target=target.name,
        target_id=target.id,
        assessment_id=assessment.id,
        actor=user.email,
        details={"finding_id": finding.id, "severity": "CRITICAL"},
    )
    db_session.add(audit_log)
    await db_session.commit()

    assert audit_log.id is not None
    assert audit_log.user_id == user.id
    assert audit_log.action == "TARGET_AUDIT_EXEC"
    assert audit_log.target == target.name


@pytest.mark.asyncio
async def test_foreign_key_cascades(db_session: AsyncSession):
    """Test that cascading delete rules delete child entities cleanly."""
    user = User(
        name="Cascade Test User",
        email="cascade@test.internal",
        role=UserRole.DEVELOPER.value,
        password_hash=hash_password("DummySecret123"),
    )
    db_session.add(user)
    await db_session.flush()

    project = Project(name="Project Cascade", owner_id=user.id)
    db_session.add(project)
    await db_session.flush()

    target = Target(
        project_id=project.id,
        name="Target Cascade",
        base_url="https://cascade.test.internal",
        allowed_domains=["cascade.test.internal"],
        authorization_confirmed=True,
    )
    db_session.add(target)
    await db_session.flush()

    endpoint = Endpoint(
        target_id=target.id,
        url="https://cascade.test.internal/test",
    )
    db_session.add(endpoint)

    assessment = Assessment(
        project_id=project.id,
        target_id=target.id,
        configuration={},
    )
    db_session.add(assessment)
    await db_session.flush()

    finding = Finding(
        assessment_id=assessment.id,
        title="Cascade Finding",
        description="Finding to test cascade",
        category="Test Category",
        remediation="Test Fix",
    )
    db_session.add(finding)
    await db_session.flush()

    evidence = Evidence(
        finding_id=finding.id,
        sanitized_data={"info": "cascade"},
    )
    retest = Retest(
        finding_id=finding.id,
        previous_status="OPEN",
        current_status="OPEN",
    )
    db_session.add_all([evidence, retest])
    await db_session.commit()

    # Verify entities exist
    f_res = await db_session.execute(select(Finding).where(Finding.id == finding.id))
    assert f_res.scalar_one_or_none() is not None

    # Delete project -> should cascade delete targets, assessments, endpoints, findings, evidence, retests
    await db_session.delete(project)
    await db_session.commit()

    # Check that child entities were removed
    t_check = await db_session.execute(select(Target).where(Target.id == target.id))
    assert t_check.scalar_one_or_none() is None

    a_check = await db_session.execute(select(Assessment).where(Assessment.id == assessment.id))
    assert a_check.scalar_one_or_none() is None

    ep_check = await db_session.execute(select(Endpoint).where(Endpoint.id == endpoint.id))
    assert ep_check.scalar_one_or_none() is None

    f_check = await db_session.execute(select(Finding).where(Finding.id == finding.id))
    assert f_check.scalar_one_or_none() is None

    ev_check = await db_session.execute(select(Evidence).where(Evidence.id == evidence.id))
    assert ev_check.scalar_one_or_none() is None

    r_check = await db_session.execute(select(Retest).where(Retest.id == retest.id))
    assert r_check.scalar_one_or_none() is None

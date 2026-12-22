"""
Authorization & Privilege Boundary Tests
Validates role-based permissions across:
- ADMIN
- SECURITY_ANALYST
- DEVELOPER
- VIEWER
"""
import pytest
from httpx import AsyncClient
from backend.app.core.security import create_access_token
from backend.app.models.user import User
from backend.app.models.target import Target
from backend.app.models.assessment import Assessment
from backend.app.models.finding import Finding
from backend.app.core.security import hash_password
from shared.enums import UserRole


async def create_user_with_token(db_session, name: str, email: str, role: str) -> tuple[User, dict]:
    """Helper to create a user and return (User, auth_headers)."""
    user = User(
        name=name,
        email=email,
        role=role,
        password_hash=hash_password("RoleTestPassword#2026"),
    )
    db_session.add(user)
    await db_session.flush()

    token = create_access_token(subject=user.id, role=user.role, email=user.email)
    headers = {"Authorization": f"Bearer {token}"}
    return user, headers


@pytest.mark.asyncio
async def test_admin_permissions(unauthenticated_client: AsyncClient, db_session):
    """Admin has full management capabilities across all platform resources."""
    admin_user, admin_headers = await create_user_with_token(
        db_session, "Admin User", "admin.rbac@sentinel.internal", UserRole.ADMIN.value
    )

    # 1. Admin can manage users (create user)
    user_resp = await unauthenticated_client.post(
        "/api/v1/users",
        json={"name": "New Emp", "email": "new.emp@sentinel.internal", "password": "EmpPassword123!", "role": "DEVELOPER"},
        headers=admin_headers
    )
    assert user_resp.status_code == 201

    # 2. Admin can create projects
    proj_resp = await unauthenticated_client.post(
        "/api/v1/projects",
        json={"name": "Admin Security Project", "owner_id": admin_user.id},
        headers=admin_headers
    )
    assert proj_resp.status_code == 201
    proj_id = proj_resp.json()["id"]

    # 3. Admin can configure authorized targets
    target_resp = await unauthenticated_client.post(
        "/api/v1/targets",
        json={
            "name": "Admin Target",
            "base_url": "https://admin.test.internal",
            "allowed_domains": ["admin.test.internal"],
            "authorization_confirmed": True,
            "project_id": proj_id
        },
        headers=admin_headers
    )
    assert target_resp.status_code == 201
    target_id = target_resp.json()["id"]

    # 4. Admin can start assessments
    assess_resp = await unauthenticated_client.post(
        "/api/v1/assessments",
        json={"target_id": target_id, "profile": "FULL_AUDIT"},
        headers=admin_headers
    )
    assert assess_resp.status_code == 201


@pytest.mark.asyncio
async def test_security_analyst_permissions_and_boundaries(unauthenticated_client: AsyncClient, db_session):
    """
    Security Analyst can create projects, configure targets, run assessments, validate findings, and generate reports.
    Cannot manage users.
    """
    analyst_user, analyst_headers = await create_user_with_token(
        db_session, "Analyst User", "analyst.rbac@sentinel.internal", UserRole.SECURITY_ANALYST.value
    )

    # 1. Analyst CAN create projects
    proj_resp = await unauthenticated_client.post(
        "/api/v1/projects",
        json={"name": "Analyst Project", "owner_id": analyst_user.id},
        headers=analyst_headers
    )
    assert proj_resp.status_code == 201
    proj_id = proj_resp.json()["id"]

    # 2. Analyst CAN configure authorized targets
    target_resp = await unauthenticated_client.post(
        "/api/v1/targets",
        json={
            "name": "Analyst Target",
            "base_url": "https://analyst.test.internal",
            "allowed_domains": ["analyst.test.internal"],
            "authorization_confirmed": True,
            "project_id": proj_id
        },
        headers=analyst_headers
    )
    assert target_resp.status_code == 201
    target_id = target_resp.json()["id"]

    # 3. Analyst CAN run assessments
    assess_resp = await unauthenticated_client.post(
        "/api/v1/assessments",
        json={"target_id": target_id, "profile": "FULL_AUDIT"},
        headers=analyst_headers
    )
    assert assess_resp.status_code == 201

    # 4. PRIVILEGE BOUNDARY: Analyst CANNOT manage users (HTTP 403 Forbidden)
    user_mgmt_resp = await unauthenticated_client.post(
        "/api/v1/users",
        json={"name": "Unauthorized User", "email": "unauth@sentinel.internal", "password": "Password123!", "role": "DEVELOPER"},
        headers=analyst_headers
    )
    assert user_mgmt_resp.status_code == 403


@pytest.mark.asyncio
async def test_developer_permissions_and_boundaries(unauthenticated_client: AsyncClient, db_session):
    """
    Developer can view findings, update remediation, request re-test.
    Cannot create targets, start assessments, or manage users.
    """
    dev_user, dev_headers = await create_user_with_token(
        db_session, "Dev User", "dev.rbac@sentinel.internal", UserRole.DEVELOPER.value
    )

    # Setup target, assessment, and finding in DB
    target = Target(
        name="Target for Dev",
        base_url="https://dev-target.test.internal",
        allowed_domains=["dev-target.test.internal"],
        authorization_confirmed=True
    )
    db_session.add(target)
    await db_session.flush()

    assessment = Assessment(
        target_id=target.id,
        profile="FULL_AUDIT",
        status="COMPLETED"
    )
    db_session.add(assessment)
    await db_session.flush()

    finding = Finding(
        assessment_id=assessment.id,
        title="SQLi on User Param",
        description="SQL injection vulnerability",
        category="A03:2021-Injection",
        severity="HIGH",
        remediation="Use parameterized queries",
        affected_endpoint="https://dev-target.test.internal/users"
    )
    db_session.add(finding)
    await db_session.commit()

    # 1. Developer CAN view findings
    findings_resp = await unauthenticated_client.get("/api/v1/findings", headers=dev_headers)
    assert findings_resp.status_code == 200

    # 2. Developer CAN update remediation status
    patch_resp = await unauthenticated_client.patch(
        f"/api/v1/findings/{finding.id}/remediation",
        json={"remediation_status": "IN_REMEDIATION", "notes": "Fix committed in PR #88"},
        headers=dev_headers
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["remediation_status"] == "IN_REMEDIATION"

    # 3. Developer CAN request re-test
    retest_resp = await unauthenticated_client.post(
        f"/api/v1/findings/{finding.id}/retest",
        headers=dev_headers
    )
    assert retest_resp.status_code == 200

    # 4. PRIVILEGE BOUNDARY: Developer CANNOT configure targets (403 Forbidden)
    target_resp = await unauthenticated_client.post(
        "/api/v1/targets",
        json={"name": "Dev Rogue Target", "base_url": "https://rogue.internal", "allowed_domains": ["rogue.internal"], "authorization_confirmed": True},
        headers=dev_headers
    )
    assert target_resp.status_code == 403

    # 5. PRIVILEGE BOUNDARY: Developer CANNOT start assessments (403 Forbidden)
    assess_resp = await unauthenticated_client.post(
        "/api/v1/assessments",
        json={"target_id": target.id, "profile": "FULL_AUDIT"},
        headers=dev_headers
    )
    assert assess_resp.status_code == 403

    # 6. PRIVILEGE BOUNDARY: Developer CANNOT manage users (403 Forbidden)
    user_resp = await unauthenticated_client.post(
        "/api/v1/users",
        json={"name": "Rogue User", "email": "rogue@test.internal", "password": "Password123!", "role": "DEVELOPER"},
        headers=dev_headers
    )
    assert user_resp.status_code == 403


@pytest.mark.asyncio
async def test_viewer_read_only_boundaries(unauthenticated_client: AsyncClient, db_session):
    """
    Viewer has read-only access.
    Cannot configure targets, start assessments, update remediation, or perform retests.
    """
    viewer_user, viewer_headers = await create_user_with_token(
        db_session, "Viewer User", "viewer.rbac@sentinel.internal", UserRole.VIEWER.value
    )

    # Setup target, assessment, finding
    target = Target(
        name="Viewer Target",
        base_url="https://viewer.test.internal",
        allowed_domains=["viewer.test.internal"],
        authorization_confirmed=True
    )
    db_session.add(target)
    await db_session.flush()

    assessment = Assessment(target_id=target.id, profile="FULL_AUDIT", status="COMPLETED")
    db_session.add(assessment)
    await db_session.flush()

    finding = Finding(
        assessment_id=assessment.id,
        title="Info Disclosure",
        description="Banner disclosure",
        category="A05:2021-Security Misconfiguration",
        remediation="Disable banner",
        affected_endpoint="https://viewer.test.internal/"
    )
    db_session.add(finding)
    await db_session.commit()

    # 1. Viewer CAN read targets, assessments, findings
    assert (await unauthenticated_client.get("/api/v1/targets", headers=viewer_headers)).status_code == 200
    assert (await unauthenticated_client.get("/api/v1/assessments", headers=viewer_headers)).status_code == 200
    assert (await unauthenticated_client.get("/api/v1/findings", headers=viewer_headers)).status_code == 200

    # 2. PRIVILEGE BOUNDARY: Viewer CANNOT configure targets (403)
    target_resp = await unauthenticated_client.post(
        "/api/v1/targets",
        json={"name": "Viewer Post Target", "base_url": "https://v.internal", "allowed_domains": ["v.internal"], "authorization_confirmed": True},
        headers=viewer_headers
    )
    assert target_resp.status_code == 403

    # 3. PRIVILEGE BOUNDARY: Viewer CANNOT start assessment (403)
    assess_resp = await unauthenticated_client.post(
        "/api/v1/assessments",
        json={"target_id": target.id, "profile": "FULL_AUDIT"},
        headers=viewer_headers
    )
    assert assess_resp.status_code == 403

    # 4. PRIVILEGE BOUNDARY: Viewer CANNOT update remediation (403)
    patch_resp = await unauthenticated_client.patch(
        f"/api/v1/findings/{finding.id}/remediation",
        json={"remediation_status": "IN_PROGRESS"},
        headers=viewer_headers
    )
    assert patch_resp.status_code == 403

    # 5. PRIVILEGE BOUNDARY: Viewer CANNOT run/request re-test (403)
    retest_resp = await unauthenticated_client.post(
        f"/api/v1/findings/{finding.id}/retest",
        headers=viewer_headers
    )
    assert retest_resp.status_code == 403

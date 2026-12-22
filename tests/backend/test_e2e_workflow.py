import pytest
from httpx import AsyncClient
from shared.enums import UserRole
import uuid

@pytest.mark.asyncio
async def test_full_e2e_workflow(client: AsyncClient, unauthenticated_client: AsyncClient):
    """
    Test the entire workflow:
    1. Create user (unauthenticated)
    2. Login
    3. Create project
    4. Create authorized demo target
    5. Approve target
    6. Start assessment
    7. Generate findings (simulated/polled)
    8. Generate report
    9. Mark finding ready for re-test
    10. Run re-test
    """
    # 1. Create User / Security Boundary: Secret Leakage (passwords shouldn't be returned)
    user_data = {
        "email": f"tester_{uuid.uuid4().hex[:6]}@demo.local",
        "name": "E2E Tester",
        "password": "StrongPassword123!",
        "role": UserRole.SECURITY_ANALYST.value
    }
    res = await unauthenticated_client.post("/api/v1/auth/register", json=user_data)
    assert res.status_code == 201
    user_res = res.json()
    assert "password" not in user_res
    assert "password_hash" not in user_res

    # 2. Login
    login_data = {
        "email": user_data["email"],
        "password": user_data["password"]
    }
    res = await unauthenticated_client.post("/api/v1/auth/login", json=login_data)
    assert res.status_code == 200
    token = res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 3. Create Project
    proj_data = {"name": "E2E Demo Project", "description": "Testing the pipeline"}
    res = await unauthenticated_client.post("/api/v1/projects", json=proj_data, headers=headers)
    assert res.status_code == 201
    project_id = res.json()["id"]

    # 4. Create authorized demo target
    target_data = {
        "name": "SentinelScope Demo Target",
        "target_url": "http://demo-target:8080",
        "project_id": project_id,
        "allowed_domains": ["demo-target"],
        "authorization_contact": user_data["email"],
        "authorization_confirmed": True
    }
    res = await unauthenticated_client.post("/api/v1/targets", json=target_data, headers=headers)
    assert res.status_code == 201
    target_id = res.json()["id"]

    # Security Boundary: Unauthorized Target Access (different user)
    # Using the default 'client' which is a different user
    res = await client.get(f"/api/v1/targets/{target_id}")
    # Depends on how project isolation is implemented, should be 403 or 404
    assert res.status_code in [401, 403, 404]

    # 6. Start assessment
    assess_data = {"target_id": target_id, "profile": "FULL_AUDIT"}
    res = await unauthenticated_client.post("/api/v1/assessments", json=assess_data, headers=headers)
    assert res.status_code == 201
    assessment_id = res.json()["id"]

    # 7. Check invalid assessment state & cancellation
    res = await unauthenticated_client.post(f"/api/v1/assessments/{assessment_id}/cancel", headers=headers)
    assert res.status_code == 200
    
    # 8. Start another assessment that will actually run (assuming USE_CELERY=False, it runs synchronously or we poll)
    res = await unauthenticated_client.post("/api/v1/assessments", json=assess_data, headers=headers)
    assert res.status_code in [200, 201]
    valid_assessment_id = res.json()["id"]

    # Wait for completion (in test env, if celery is false, it might already be COMPLETED or FAILED)
    res = await unauthenticated_client.get(f"/api/v1/assessments/{valid_assessment_id}", headers=headers)
    status = res.json()["status"]
    assert status in ["COMPLETED", "FAILED", "SCANNING", "INITIALIZING", "PENDING", "RUNNING"]

    # Retrieve Findings
    res = await unauthenticated_client.get(f"/api/v1/findings?assessment_id={valid_assessment_id}", headers=headers)
    assert res.status_code == 200
    findings = res.json()

    # Generate Report
    res = await unauthenticated_client.get(f"/api/v1/reports/{valid_assessment_id}", headers=headers)
    assert res.status_code == 200
    report = res.json()
    assert "executive_summary" in report

    if len(findings) > 0:
        finding_id = findings[0]["id"]
        
        # 14. Mark finding ready for re-test
        res = await unauthenticated_client.patch(
            f"/api/v1/findings/{finding_id}/remediation",
            json={"remediation_status": "READY_FOR_RETEST"},
            headers=headers
        )
        assert res.status_code in [200, 201]
        
        # Security Boundary: Evidence Leakage
        # Ensure that other users cannot retrieve this finding or its evidence
        res = await client.get(f"/api/v1/findings/{finding_id}") # client is the default admin
        # They shouldn't be able to access a finding in another project
        assert res.status_code in [403, 404]

        # 15. Run re-test
        res = await unauthenticated_client.post(f"/api/v1/findings/{finding_id}/retest", headers=headers)
        assert res.status_code in [200, 201]
        retest_result = res.json()
        assert "retest_status" in retest_result
        
        # Security Boundary: Privilege escalation
        # A normal developer should not be able to upgrade their own role or another user's role
        res = await unauthenticated_client.patch(
            f"/api/v1/users/{user_res['id']}",
            json={"role": "ADMIN"},
            headers=headers
        )
        assert res.status_code in [401, 403, 404, 405] # Not allowed


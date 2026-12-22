"""
Tests for Users and Projects API Endpoints
"""
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_user_api_lifecycle(client: AsyncClient):
    # 1. Create User
    payload = {
        "name": "Jane Auditor",
        "email": "jane@audit.internal",
        "password": "SecurePassword1234!",
        "role": "AUDITOR"
    }
    resp = await client.post("/api/v1/users", json=payload)
    assert resp.status_code == 201
    user_data = resp.json()
    assert user_data["name"] == "Jane Auditor"
    assert user_data["email"] == "jane@audit.internal"
    assert user_data["role"] == "AUDITOR"
    # Ensure password or hash is NEVER exposed in API response
    assert "password" not in user_data
    assert "password_hash" not in user_data
    user_id = user_data["id"]

    # 2. Duplicate email rejected
    dup_resp = await client.post("/api/v1/users", json=payload)
    assert dup_resp.status_code == 409

    # 3. Get User
    get_resp = await client.get(f"/api/v1/users/{user_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == user_id

    # 4. List Users
    list_resp = await client.get("/api/v1/users")
    assert list_resp.status_code == 200
    assert len(list_resp.json()) >= 1

    # 5. Delete User
    del_resp = await client.delete(f"/api/v1/users/{user_id}")
    assert del_resp.status_code == 204

    # 6. Verify User is deleted
    get_del = await client.get(f"/api/v1/users/{user_id}")
    assert get_del.status_code == 404

    # 7. Delete non-existent user returns 404
    del_again = await client.delete(f"/api/v1/users/{user_id}")
    assert del_again.status_code == 404


@pytest.mark.asyncio
async def test_delete_user_self_prevention(client: AsyncClient, db_session):
    # Retrieve current admin user from database
    admin_list = await client.get("/api/v1/users")
    assert admin_list.status_code == 200
    current_admin = next(u for u in admin_list.json() if u["email"] == "testadmin@sentinel.internal")

    # Attempting to delete own admin account should be blocked with 400
    del_self = await client.delete(f"/api/v1/users/{current_admin['id']}")
    assert del_self.status_code == 400
    assert "Cannot delete your own administrative account" in del_self.json()["detail"]


@pytest.mark.asyncio
async def test_project_api_lifecycle_and_associations(client: AsyncClient):
    # Setup owner user first
    user_resp = await client.post(
        "/api/v1/users",
        json={"name": "Project Owner", "email": "owner@project.internal", "password": "OwnerSecretPassword99!", "role": "DEVELOPER"}
    )
    assert user_resp.status_code == 201
    owner_id = user_resp.json()["id"]

    # 1. Create Project
    proj_payload = {
        "name": "E-Commerce Penetration Test",
        "description": "Blackbox penetration testing for online checkout system",
        "owner_id": owner_id
    }
    p_resp = await client.post("/api/v1/projects", json=proj_payload)
    assert p_resp.status_code == 201
    proj_data = p_resp.json()
    project_id = proj_data["id"]
    assert proj_data["name"] == proj_payload["name"]
    assert proj_data["owner_id"] == owner_id

    # 2. Get Project
    get_resp = await client.get(f"/api/v1/projects/{project_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == project_id

    # 3. List Projects
    list_resp = await client.get(f"/api/v1/projects?owner_id={owner_id}")
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 1

    # 4. Create Target linked to this Project
    target_payload = {
        "name": "Storefront API",
        "base_url": "https://storefront.acme.internal",
        "allowed_domains": ["storefront.acme.internal"],
        "authorization_contact": "sec@acme.internal",
        "authorization_confirmed": True,
        "project_id": project_id
    }
    t_resp = await client.post("/api/v1/targets", json=target_payload)
    assert t_resp.status_code == 201
    target_id = t_resp.json()["id"]
    assert t_resp.json()["project_id"] == project_id

    # 5. Query Project Targets
    proj_targets_resp = await client.get(f"/api/v1/projects/{project_id}/targets")
    assert proj_targets_resp.status_code == 200
    assert len(proj_targets_resp.json()) == 1
    assert proj_targets_resp.json()[0]["id"] == target_id

    # 6. Delete Project (Cascades to target)
    del_resp = await client.delete(f"/api/v1/projects/{project_id}")
    assert del_resp.status_code == 204

    # Verify project deleted
    get_again = await client.get(f"/api/v1/projects/{project_id}")
    assert get_again.status_code == 404

    # Verify associated target was cascade deleted
    t_again = await client.get(f"/api/v1/targets/{target_id}")
    assert t_again.status_code == 404

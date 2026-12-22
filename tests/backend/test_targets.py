"""
Target Management and Scope Enforcement Tests
"""
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_target_creation_requires_authorization(client: AsyncClient):
    payload = {
        "name": "Unauthorized Test Target",
        "target_url": "https://unauthorized.example.com",
        "allowed_domains": ["unauthorized.example.com"],
        "authorization_contact": "hacker@example.com",
        "authorization_confirmed": False  # Not confirmed
    }
    response = await client.post("/api/v1/targets", json=payload)
    assert response.status_code == 400
    assert "Authorization rejected" in response.json()["detail"]


@pytest.mark.asyncio
async def test_target_creation_domain_mismatch_rejected(client: AsyncClient):
    payload = {
        "name": "Scope Mismatch Target",
        "target_url": "https://target-one.example.com",
        "allowed_domains": ["target-two.example.com"],  # Doesn't match target_url
        "authorization_contact": "security@example.com",
        "authorization_confirmed": True
    }
    response = await client.post("/api/v1/targets", json=payload)
    assert response.status_code == 400
    assert "must be explicitly matched" in response.json()["detail"]


@pytest.mark.asyncio
async def test_target_crud_lifecycle(client: AsyncClient):
    payload = {
        "name": "Authorized API Gateway",
        "target_url": "https://api.sentinel-audit.internal",
        "allowed_domains": ["api.sentinel-audit.internal", "*.sentinel-audit.internal"],
        "url_prefixes": ["https://api.sentinel-audit.internal/v1"],
        "excluded_paths": ["/logout"],
        "authorization_contact": "admin@sentinel-audit.internal",
        "authorization_confirmed": True
    }
    # Create
    create_resp = await client.post("/api/v1/targets", json=payload)
    assert create_resp.status_code == 201
    target_data = create_resp.json()
    target_id = target_data["id"]
    assert target_data["name"] == payload["name"]
    assert target_data["authorization_token"] is not None

    # Get
    get_resp = await client.get(f"/api/v1/targets/{target_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == target_id

    # List
    list_resp = await client.get("/api/v1/targets")
    assert list_resp.status_code == 200
    assert len(list_resp.json()) >= 1

    # Delete
    del_resp = await client.delete(f"/api/v1/targets/{target_id}")
    assert del_resp.status_code == 204

    # Confirm deleted
    get_again = await client.get(f"/api/v1/targets/{target_id}")
    assert get_again.status_code == 404

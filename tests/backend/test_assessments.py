"""
Assessments API Tests
"""
import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_start_assessment_success(client: AsyncClient):
    # First create target
    target_payload = {
        "name": "Target For Assessment",
        "target_url": "https://auth.example.com",
        "allowed_domains": ["auth.example.com"],
        "authorization_contact": "sec@example.com",
        "authorization_confirmed": True
    }
    t_resp = await client.post("/api/v1/targets", json=target_payload)
    assert t_resp.status_code == 201
    target_id = t_resp.json()["id"]

    # Start assessment
    a_payload = {
        "target_id": target_id,
        "profile": "FULL_AUDIT"
    }
    a_resp = await client.post("/api/v1/assessments", json=a_payload)
    assert a_resp.status_code == 201
    assessment = a_resp.json()
    assert assessment["target_id"] == target_id
    assert assessment["profile"] == "FULL_AUDIT"

    # List assessments
    list_resp = await client.get(f"/api/v1/assessments?target_id={target_id}")
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 1


@pytest.mark.asyncio
async def test_start_assessment_nonexistent_target_fails(client: AsyncClient):
    a_payload = {
        "target_id": "non-existent-uuid-1234",
        "profile": "FULL_AUDIT"
    }
    a_resp = await client.post("/api/v1/assessments", json=a_payload)
    assert a_resp.status_code == 404

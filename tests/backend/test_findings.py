"""
Findings and Remediation API Tests
"""
import pytest
from httpx import AsyncClient
from backend.app.models.finding import Finding
from backend.app.models.assessment import Assessment
from backend.app.models.target import Target


@pytest.mark.asyncio
async def test_finding_remediation_lifecycle(client: AsyncClient, db_session):
    # Setup test target and assessment directly in DB
    target = Target(
        name="Remediation Target",
        target_url="https://app.test.internal",
        allowed_domains=["app.test.internal"],
        authorization_contact="sec@test.internal",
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
        title="Missing CSP Header",
        description="CSP header is missing from responses.",
        owasp_category="A05:2021-Security Misconfiguration",
        cvss_score=6.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        severity="MEDIUM",
        status="CONFIRMED_FINDING",
        remediation_status="OPEN",
        affected_endpoint="https://app.test.internal/",
        remediation_advice="Add Content-Security-Policy header."
    )
    db_session.add(finding)
    await db_session.commit()

    # Query finding
    get_resp = await client.get(f"/api/v1/findings/{finding.id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["remediation_status"] == "OPEN"

    # Update status to IN_REMEDIATION
    patch_resp = await client.patch(
        f"/api/v1/findings/{finding.id}/remediation",
        json={"remediation_status": "IN_REMEDIATION", "notes": "Assigned to sprint 4"}
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["remediation_status"] == "IN_REMEDIATION"

    # Update status to RESOLVED
    patch_resp2 = await client.patch(
        f"/api/v1/findings/{finding.id}/remediation",
        json={"remediation_status": "RESOLVED", "notes": "Config added in Nginx PR #42"}
    )
    assert patch_resp2.status_code == 200
    assert patch_resp2.json()["remediation_status"] == "RESOLVED"


@pytest.mark.asyncio
async def test_taxonomy_endpoint(client: AsyncClient):
    resp = await client.get("/api/v1/taxonomy")
    assert resp.status_code == 200
    data = resp.json()
    assert data["version"] == "2021"
    assert data["asvs_version"] == "4.0.3"
    assert len(data["categories"]) == 10
    assert len(data["asvs_controls"]) >= 10
    assert len(data["rule_mappings"]) >= 8

    # Check that authentic ASVS control is present
    req_ids = [c["requirement_id"] for c in data["asvs_controls"]]
    assert "V14.4.1" in req_ids
    assert "V3.4.1" in req_ids

    # Check rule mapping
    rule_ids = [r["rule_id"] for r in data["rule_mappings"]]
    assert "RULE-SEC-001" in rule_ids
    assert "RULE-SEC-002" in rule_ids


@pytest.mark.asyncio
async def test_findings_taxonomy_fields_and_filtering(client: AsyncClient, db_session):
    target = Target(
        name="Taxonomy Target",
        target_url="https://tax.test.internal",
        allowed_domains=["tax.test.internal"],
        authorization_contact="sec@test.internal",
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

    # Create finding with A05, rule_id, asvs_control
    f1 = Finding(
        assessment_id=assessment.id,
        title="Missing CSP Header",
        description="CSP missing",
        owasp_category="A05:2021-Security Misconfiguration",
        rule_id="RULE-SEC-001",
        asvs_control="V14.4.1",
        confidence="HIGH",
        severity="MEDIUM",
        status="CONFIRMED_FINDING",
        remediation_status="OPEN",
        affected_endpoint="https://tax.test.internal/",
        remediation="Deploy Content-Security-Policy header"
    )
    # Create finding with A07, rule_id, asvs_control
    f2 = Finding(
        assessment_id=assessment.id,
        title="Insecure Cookie Session",
        description="Cookie missing Secure flag",
        owasp_category="A07:2021-Identification and Authentication Failures",
        rule_id="RULE-SEC-002",
        asvs_control="V3.4.1",
        confidence="CONFIRMED",
        severity="LOW",
        status="CONFIRMED_FINDING",
        remediation_status="OPEN",
        affected_endpoint="https://tax.test.internal/login",
        remediation="Set Secure attribute on session cookies"
    )
    db_session.add_all([f1, f2])
    await db_session.commit()

    # Query all findings
    resp_all = await client.get("/api/v1/findings")
    assert resp_all.status_code == 200
    all_findings = resp_all.json()
    f1_item = next(f for f in all_findings if f["id"] == f1.id)
    assert f1_item["rule_id"] == "RULE-SEC-001"
    assert f1_item["asvs_control"] == "V14.4.1"
    assert f1_item["confidence"] == "HIGH"
    assert f1_item["remediation"] == "Deploy Content-Security-Policy header"

    # Query with owasp_category filter = A05
    resp_a05 = await client.get("/api/v1/findings?owasp_category=A05")
    assert resp_a05.status_code == 200
    a05_findings = resp_a05.json()
    assert any(f["id"] == f1.id for f in a05_findings)
    assert not any(f["id"] == f2.id for f in a05_findings)

    # Query with owasp_category filter = A07
    resp_a07 = await client.get("/api/v1/findings?owasp_category=A07")
    assert resp_a07.status_code == 200
    a07_findings = resp_a07.json()
    assert any(f["id"] == f2.id for f in a07_findings)
    assert not any(f["id"] == f1.id for f in a07_findings)


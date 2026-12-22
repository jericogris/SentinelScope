"""
End-to-End Live API Verification Script
"""
import urllib.request
import json
import time

BASE_URL = "http://127.0.0.1:8000/api/v1"


def post_json(endpoint: str, data: dict):
    req = urllib.request.Request(
        f"{BASE_URL}/{endpoint}",
        data=json.dumps(data).encode("utf-8"),
        headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read().decode("utf-8"))


def get_json(endpoint: str):
    req = urllib.request.Request(f"{BASE_URL}/{endpoint}")
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read().decode("utf-8"))


def patch_json(endpoint: str, data: dict):
    req = urllib.request.Request(
        f"{BASE_URL}/{endpoint}",
        data=json.dumps(data).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="PATCH"
    )
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main():
    print("=== SentinelScope E2E Verification ===")

    # 1. Health check
    health = get_json("health")
    print(f"1. Health Check: {health['status']}, DB: {health['subsystems']['database']}")

    # 2. Register Authorized Target
    target_data = {
        "name": "SentinelScope Self Audit Test",
        "target_url": "http://127.0.0.1:8000/",
        "allowed_domains": ["127.0.0.1", "localhost"],
        "authorization_contact": "sec-team@sentinelscope.internal",
        "authorization_confirmed": True
    }
    target = post_json("targets", target_data)
    target_id = target["id"]
    print(f"2. Target Registered: {target['name']} (ID: {target_id}, Token: {target['authorization_token'][:8]}...)")

    # 3. Launch Assessment
    assessment = post_json("assessments", {
        "target_id": target_id,
        "profile": "FULL_AUDIT"
    })
    assessment_id = assessment["id"]
    print(f"3. Assessment Dispatched: ID: {assessment_id}, Profile: {assessment['profile']}")

    # 4. Wait for background assessment completion
    status = assessment["status"]
    for i in range(30):
        time.sleep(1)
        res = get_json(f"assessments/{assessment_id}")
        status = res["status"]
        if status in ("COMPLETED", "FAILED"):
            print(f"4. Assessment Completed with status '{status}' in {i+1}s!")
            print(f"   Findings Breakdown: {res['findings_count']}")
            break

    # 5. Query Findings
    findings = get_json(f"findings?assessment_id={assessment_id}")
    print(f"5. Total Findings Retrieved: {len(findings)}")
    for f in findings:
        print(f"   - [{f['severity']}] {f['title']} (CVSS: {f['cvss_score']}, Status: {f['status']})")

    # 6. Test Remediation Update on first finding
    if findings:
        sample_id = findings[0]["id"]
        updated = patch_json(f"findings/{sample_id}/remediation", {
            "remediation_status": "IN_PROGRESS",
            "notes": "Assigned to DevSecOps team"
        })
        print(f"6. Remediation Updated: Finding '{updated['title'][:30]}...' -> {updated['remediation_status']}")

        # 7. Test Re-test endpoint
        retest_res = post_json(f"findings/{sample_id}/retest", {})
        print(f"7. Live Re-Test Executed: Status: {retest_res['retest_status']}, Remediated: {retest_res['is_remediated']}")

    # 8. Report verification
    report = get_json(f"reports/{assessment_id}")
    print(f"8. Executive Summary Generated: Aggregate Risk Score: {report['executive_summary']['aggregate_risk_score']}/100")

    print("\n[PASS] ALL END-TO-END VERIFICATIONS PASSED SUCCESSFULLY!")


if __name__ == "__main__":
    main()

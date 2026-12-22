# SentinelScope Security Policy & Rules of Engagement

## Mission & Boundary Statement

SentinelScope is engineered strictly for **defensive, evidence-driven security assessment of explicitly authorized applications**. It is prohibited from being operated as an offensive, uncoordinated, or destructive testing utility.

---

## 1. Explicit Authorization Mandate

Before any assessment can initiate against a target:
1. **Domain Ownership / Authorization Assertion**:
   - The user must explicitly register the target domain and declare written authorization from the system owner.
   - For automated verification, targets can be validated via HTTP `.well-known/sentinelscope.txt` or DNS TXT records containing a unique assessment authorization token.
2. **Scope Boundary Enforcement**:
   - The `ScopeGuard` enforces that only URLs matching the approved domain wildcard or strict URL prefix are contacted.
   - Third-party CDNs, external OAuth providers (Google, GitHub, Microsoft), external analytics, and external dependencies are excluded from active evaluation.

---

## 2. Non-Destructive Assessment Guarantee

The assessment engine is strictly non-destructive:
- **No Data Mutation**: Requests are limited to safe HTTP methods (`GET`, `HEAD`, `OPTIONS`) and controlled simulated requests without mutating state.
- **No Brute-Forcing**: The engine does not execute dictionary credential attacks, rate-limit bypassing, or volumetric traffic flooding.
- **No Exploitative Payloads**: The engine detects vulnerabilities by structural inspection, configuration diffs, and passive header/DOM validation. No offensive exploits or remote execution payloads are deployed.
- **Evidence Sanitization**: Any collected evidence (HTTP headers, query strings, cookies) has sensitive values (passwords, tokens, bearer headers, session IDs) automatically redacted before persisting into database reports.

---

## 3. Responsible Disclosure & Remediation Lifecyle

Findings are structured to empower engineers rather than merely pointing out flaws:
- Precise OWASP Top 10 (2021) categorization.
- Industry-standard CVSS v3.1 base metric scoring.
- Exact reproduction steps with sanitized HTTP evidence.
- Concrete remediation recipes (e.g. Nginx, Apache, FastAPI, Next.js, and Express header code snippets).
- Automated re-testing to confirm whether applied code fixes successfully remediated the issue.

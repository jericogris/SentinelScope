# SentinelScope Architecture & Design Specification

SentinelScope is an evidence-driven, automated security assessment platform designed exclusively for **authorized** web applications. It systematically maps attack surfaces, detects potential security weaknesses using non-destructive inspection, validates findings with secondary confirmation passes to eliminate false positives, safely gathers cryptographic and HTTP evidence, maps each issue to OWASP Top 10 (2021) and CVSS v3.1 scores, and produces developer-friendly remediation blueprints.

---

## 1. System Overview & Monorepo Topology

```
sentinelscope/
├── frontend/             # Next.js 14+ (React, TypeScript, Semantic CSS Tokens)
├── backend/              # FastAPI Async REST API service
├── assessment-engine/    # Modular security evaluation & validation engine
├── shared/               # Universal domain schemas, models, and CVSS calculators
├── docker/               # Container configurations & orchestration assets
├── docs/                 # Architectural specifications & rules of engagement
└── tests/                # Unit, integration, and security scope test suites
```

---

## 2. High-Level Architectural Diagram

```mermaid
graph TD
    User([Security Engineer / Developer]) -->|HTTPS / UI| Frontend[Frontend: Next.js + React]
    Frontend -->|REST API Requests| Backend[Backend: FastAPI Service]

    subgraph "Core Data & State Management"
        Backend -->|Async ORM| Postgres[(PostgreSQL / SQLite Storage)]
        Backend -->|Dispatch Assessment| Queue[Redis Broker / Task Dispatcher]
        Queue -->|Consume Task| Worker[Assessment Engine Worker]
    end

    subgraph "Assessment Engine Pipeline"
        Worker --> ScopeGuard{Scope Guard: Strict Boundary Enforcement}
        ScopeGuard -->|In-Scope| SurfaceDiscovery[Surface Discovery: Route & Technology Spider]
        ScopeGuard -->|Out-of-Scope| DropAbort[Abort / Log Scope Violation]

        SurfaceDiscovery --> WeaknessAnalyzers[Modular Weakness Analyzers]
        WeaknessAnalyzers --> SecurityHeaders[Security Headers Analyzer]
        WeaknessAnalyzers --> CORSAnalyzer[CORS & Origin Inspector]
        WeaknessAnalyzers --> CookieAuditor[Cookie Security Auditor]
        WeaknessAnalyzers --> TLSAnalyzer[TLS & Transport Security Auditor]
        WeaknessAnalyzers --> InfoDisclosure[Information Disclosure Probe]

        WeaknessAnalyzers --> CandidateFindings[Potential Weaknesses: Unconfirmed]
        CandidateFindings --> Verifier{Two-Phase Verifier}
        Verifier -->|Confirmed by Differential Proof| EvidenceCollector[Evidence Collector: Proof Artifacts]
        Verifier -->|Unverifiable / Anomaly| DiscardFP[Status: False Positive]

        EvidenceCollector --> CVSS_OWASP[CVSS 3.1 & OWASP Mapper]
        CVSS_OWASP --> ResultPersistence[(Write Confirmed Findings to DB)]
    end

    ResultPersistence --> Backend
    Backend -->|Live Scan Status & Reports| Frontend
```

---

## 3. Core Engine Lifecycle & Two-Phase Verification

SentinelScope prevents noise and alerts fatigue by enforcing a strict **two-phase verification pipeline**:

1. **Phase 1: Detection & Candidate Generation (`POTENTIAL_WEAKNESS`)**
   - The engine analyzes responses, headers, cookies, and DOM attributes.
   - Any observed anomaly or deviation from baseline standard is tagged as a candidate finding.

2. **Phase 2: Active Non-Destructive Verification (`VERIFICATION_CHECK`)**
   - The engine validates the finding using a secondary confirmation probe:
     - E.g., for CORS: verifying that sending a controlled test origin triggers `Access-Control-Allow-Origin` with credentials reflected, rather than relying solely on static headers.
     - E.g., for Cookie flags: checking cookie behavior across secure vs insecure simulated handshakes.
     - E.g., for Security Headers: testing multiple representative endpoints (API routes, root, static assets) to confirm platform-wide absence rather than an isolated route anomaly.
   - If verified, status becomes `CONFIRMED_FINDING`. If debunked, it is tagged `FALSE_POSITIVE` with an explanation.

```mermaid
stateDiagram-v2
    [*] --> TargetConfigured: Authorized Target Defined
    TargetConfigured --> InScopeCheck: Verify Signed Authorization & RegEx
    InScopeCheck --> SurfaceDiscovered: Crawl & Catalog Routes
    SurfaceDiscovered --> PotentialWeakness: Analyzer Flagged Candidate
    PotentialWeakness --> VerificationProbe: Secondary Non-Destructive Check
    VerificationProbe --> ConfirmedFinding: Reproducible Proof Collected
    VerificationProbe --> FalsePositive: Did Not Reproduce
    ConfirmedFinding --> RemediationPending: Tracked for Developers
    RemediationPending --> RetestScheduled: Developer Requests Retest
    RetestScheduled --> VerificationProbe: Target Re-evaluation
    ConfirmedFinding --> Resolved: Fix Confirmed
```

---

## 4. Scope Guard & Rules of Engagement

The `ScopeGuard` is an inviolable gatekeeper:
- Every HTTP request passing through the assessment engine must pass `ScopeGuard.validate_url(url)`.
- If an application redirects to a third-party identity provider, CDN, or foreign domain, the engine **strictly halts or isolates analysis to the authorized domain regex**.
- No destructive payloads, SQL injection fuzzing, denial-of-service, or credential brute-forcing are performed.

---

## 5. CVSS v3.1 and OWASP Mapping Strategy

Each finding generated by the platform is deterministically scored against CVSS v3.1:
- Base Metrics: Attack Vector (AV), Attack Complexity (AC), Privileges Required (PR), User Interaction (UI), Scope (S), Confidentiality (C), Integrity (I), Availability (A).
- Mapped to OWASP Top 10 (2021):
  - `A01:2021` - Broken Access Control
  - `A02:2021` - Cryptographic Failures
  - `A03:2021` - Injection
  - `A04:2021` - Insecure Design
  - `A05:2021` - Security Misconfiguration
  - `A06:2021` - Vulnerable and Outdated Components
  - `A07:2021` - Identification and Authentication Failures
  - `A08:2021` - Software and Data Integrity Failures
  - `A09:2021` - Security Logging and Monitoring Failures
  - `A10:2021` - Server-Side Request Forgery (SSRF)

---

## 6. Database Schema Design

- **`targets`**: Holds target URL, authorized domains list, IP range allowlists, authorization contact person, verification token, and timestamps.
- **`assessments`**: Stores run state (`PENDING`, `RUNNING`, `COMPLETED`, `FAILED`), configuration profiles, initiator, summary counts, started_at, completed_at.
- **`findings`**: Contains title, description, severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`), status (`POTENTIAL`, `CONFIRMED`, `FALSE_POSITIVE`), remediation_status (`OPEN`, `IN_PROGRESS`, `RESOLVED`, `ACCEPTED_RISK`), OWASP category, CVSS score & vector string, affected endpoint, HTTP evidence payload (sanitized request/response), remediation guidance, and retest history.
- **`audit_logs`**: Tamper-evident log of every assessment run, scope verification check, and status update.

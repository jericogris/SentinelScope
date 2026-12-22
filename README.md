# SentinelScope 🛡️

**Production-Quality, Evidence-Driven Security Assessment Platform for Authorized Applications**

SentinelScope is an automated security audit and weakness validation platform designed to empower developers and DevSecOps teams to assess, validate, and remediate application security risks safely and reliably.

---

## Key Features

1. **Surface Discovery & Fingerprinting**: Maps accessible endpoints, methods, headers, and client-side structures within authorized boundaries.
2. **Non-Destructive Weakness Detection**: Identifies critical security misconfigurations (Security Headers, CORS policies, Cookie flags, TLS parameters, Information Disclosure, Form protections) without intrusive exploits.
3. **Two-Phase Verification Pipeline**: Filters out false positives by running secondary non-destructive confirmation checks before elevating an alert to `CONFIRMED`.
4. **Evidence Collection**: Preserves reproducible, sanitized HTTP request/response artifacts as indisputable proof.
5. **Standards Mapping**: Computes standardized **CVSS v3.1** scores (Base Vector) and tags each issue with the corresponding **OWASP Top 10 (2021)** category.
6. **Developer-Friendly Reports & Remediation**: Generates tailored fix instructions and framework configuration snippets (FastAPI, Next.js, Nginx, etc.).
7. **Remediation & Re-Testing**: Tracks issue lifecycles (`OPEN` → `IN_PROGRESS` → `RESOLVED`) with one-click re-testing.

---

## Monorepo Layout

```
sentinelscope/
├── frontend/             # Next.js 14+ Dashboard (React, TypeScript, Semantic CSS)
├── backend/              # FastAPI Application (Async SQLAlchemy, REST Endpoints)
├── assessment-engine/    # Security evaluation engine, ScopeGuard, Analyzers
├── shared/               # Shared domain models, enums, CVSS & OWASP definitions
├── docker/               # Dockerfiles & container orchestration assets
├── docs/                 # Architecture, security policies, API guides
└── tests/                # Automated tests (Backend, Engine, ScopeGuard)
```

---

## Quickstart

### Prerequisites
- Python 3.11+
- Node.js 18+ & npm
- Docker & Docker Compose (Optional, for containerized deployment)

### 1. Local Environment Setup

#### Setup Python Virtual Environment:
```bash
# Windows
python -m venv venv
.\venv\Scripts\activate

# Linux / macOS
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r backend/requirements.txt
```

#### Setup Frontend:
```bash
cd frontend
npm install
```

### 2. Running Locally

#### Start the FastAPI Backend:
```bash
# From workspace root with venv activated
python -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 --reload
```
API Documentation will be available at: `http://localhost:8000/docs`
Health check endpoint: `http://localhost:8000/api/v1/health`

#### Start the Next.js Frontend:
```bash
cd frontend
npm run dev
```
Frontend interface will be available at: `http://localhost:3000`

### 3. Running with Docker Compose

```bash
docker-compose up --build
```

---

## Running Automated Tests

```bash
# Run backend and assessment engine tests
pytest tests/ -v

# Run frontend build verification
cd frontend
npm run build
```

---

## Authorized Use Only

> **WARNING**: SentinelScope is strictly designed for systems you own or have explicit, documented authorization to test. Refer to [SECURITY_POLICY.md](docs/SECURITY_POLICY.md) for full rules of engagement.

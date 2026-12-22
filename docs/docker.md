# SentinelScope Docker & Deployment Guide

This guide covers how to run, deploy, and manage SentinelScope using Docker. The platform has been fully containerized using multi-stage builds and docker-compose for easy orchestration.

## Overview

The `docker-compose.yml` spins up the following isolated services:
1. **frontend**: Next.js React Dashboard (Node 20).
2. **backend**: FastAPI Application serving the core API (Python 3.11).
3. **worker**: Celery worker responsible for running background security assessments, ensuring the API is non-blocking (Python 3.11).
4. **db**: PostgreSQL 16 database for robust, persistent relational data.
5. **redis**: Redis 7 for Celery task queuing and result backend.

---

## 1. Development Startup

Starting the entire SentinelScope platform is straightforward using Docker Compose.

### Prerequisites
- Docker
- Docker Compose

### Startup Steps

1. **Configure Environment Variables**
   Ensure you have a `.env` file at the root of the project.
   ```bash
   cp .env.example .env
   ```
   *(By default, `.env.example` points to PostgreSQL and enables Celery.)*

2. **Start the Platform**
   Run the following command to build the images and start the containers in detached mode:
   ```bash
   docker compose up --build -d
   ```

3. **Verify Health**
   You can verify that all containers are running and healthy:
   ```bash
   docker compose ps
   ```
   The backend API runs on `http://localhost:8000`. The frontend is accessible at `http://localhost:3000`.

4. **View Logs**
   To see live logs from the assessment engine worker (useful when running scans):
   ```bash
   docker compose logs -f worker
   ```

---

## 2. Database Migration

The platform relies on Alembic for schema migrations. While `docker-compose up` will start the database, you must ensure the schema is up-to-date.

**To run migrations against the Dockerized PostgreSQL database:**

```bash
# Execute alembic upgrade head inside the running backend container
docker compose exec backend alembic upgrade head
```

*Note: If this is a fresh setup, Alembic will create all necessary tables automatically.*

**To create a new migration after modifying models:**
```bash
docker compose exec backend alembic revision --autogenerate -m "description of changes"
```

---

## 3. Test Execution

Automated tests should be executed inside the container context to guarantee identical environments and avoid polluting your local machine.

**Run Backend/Engine Pytest Suite:**
```bash
docker compose exec backend pytest tests/ -v
```

**Run Frontend Build Verification:**
```bash
# This is usually checked during the Dockerfile multi-stage build, but can be run manually:
docker compose exec frontend npm run build
```

---

## 4. Production Considerations

When moving SentinelScope from development to a production environment, adhere to the following best practices:

### 1. Security & Secrets Management
- **No Secrets in Images:** None of our Dockerfiles bake secrets into the images. Always pass secrets (e.g., `SECRET_KEY`, `POSTGRES_PASSWORD`) via the `.env` file or a secrets manager (AWS Secrets Manager, HashiCorp Vault) at runtime.
- **Change Default Passwords:** The `.env.example` file contains default, predictable passwords. You **MUST** change these in production.

### 2. Non-Root Containers
- The `frontend`, `backend`, and `worker` Dockerfiles are explicitly configured to run as a non-root `node` or `sentinel` user. This limits the blast radius if a container is compromised.

### 3. Persistent Volumes
- **Database (`postgres_data`):** The Postgres container mounts this volume to ensure findings and configurations survive container restarts.
- **Evidence Storage (`evidence_data`):** Assessment evidence (HTTP dumps, screenshots) is mounted to `/app/evidence` so artifacts are not lost when the backend/worker restarts.
- **Backups:** Ensure regular snapshots of the `postgres_data` and `evidence_data` volumes are captured by your orchestration platform.

### 4. Reverse Proxy & TLS
- Do not expose port `8000` or `3000` directly to the internet.
- Place a reverse proxy (e.g., Nginx, Traefik, AWS ALB) in front of the `frontend` and `backend` containers.
- Terminate SSL/TLS at the reverse proxy. 

### 5. Worker Scaling
- If running many concurrent assessments, the `worker` service can be scaled up easily.
- Example: `docker compose up --scale worker=3 -d`
- Ensure your Redis and Postgres databases are provisioned with sufficient connection limits to handle the scaled workers.

"""
SentinelScope FastAPI Main Application Entrypoint
"""
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import sys
import os

# Ensure shared and assessment-engine packages are on PYTHONPATH
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(CURRENT_DIR, "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

ASSESSMENT_ENGINE_DIR = os.path.join(PROJECT_ROOT, "assessment-engine")
if ASSESSMENT_ENGINE_DIR not in sys.path:
    sys.path.insert(0, ASSESSMENT_ENGINE_DIR)

from backend.app.core.config import settings
from backend.app.core.database import init_db
from backend.app.api.v1.router import api_v1_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize database schemas
    await init_db()
    yield


app = FastAPI(
    title="SentinelScope Security Assessment Platform",
    description="Automated, evidence-driven security assessment platform for authorized applications only.",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount API v1 router
app.include_router(api_v1_router, prefix=settings.API_V1_STR)


@app.get("/", tags=["Root"])
async def root():
    return {
        "platform": "SentinelScope",
        "description": "Evidence-Driven Security Assessment Platform (Authorized Applications Only)",
        "docs_url": "/docs",
        "health_check": f"{settings.API_V1_STR}/health",
        "version": "1.0.0"
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.app.main:app", host=settings.BACKEND_HOST, port=settings.BACKEND_PORT, reload=settings.DEBUG)

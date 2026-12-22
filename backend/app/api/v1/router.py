"""
API v1 Router Aggregator
"""
from fastapi import APIRouter
from backend.app.api.v1.health import router as health_router
from backend.app.api.v1.users import router as users_router
from backend.app.api.v1.projects import router as projects_router
from backend.app.api.v1.targets import router as targets_router
from backend.app.api.v1.assessments import router as assessments_router
from backend.app.api.v1.findings import router as findings_router
from backend.app.api.v1.reports import router as reports_router
from backend.app.api.v1.audit_logs import router as audit_logs_router
from backend.app.api.v1.dashboard import router as dashboard_router

from backend.app.api.v1.auth import router as auth_router

api_v1_router = APIRouter()

api_v1_router.include_router(health_router)
api_v1_router.include_router(auth_router)
api_v1_router.include_router(users_router)
api_v1_router.include_router(projects_router)
api_v1_router.include_router(targets_router)
api_v1_router.include_router(assessments_router)
api_v1_router.include_router(findings_router)
api_v1_router.include_router(reports_router)
api_v1_router.include_router(audit_logs_router)
api_v1_router.include_router(dashboard_router)



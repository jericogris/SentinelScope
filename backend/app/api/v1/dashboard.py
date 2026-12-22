from typing import Optional
from datetime import datetime, timezone, timedelta
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_, true, cast, Date

from backend.app.core.database import get_db
from backend.app.models.user import User
from backend.app.models.finding import Finding
from backend.app.models.assessment import Assessment
from backend.app.models.retest import Retest
from backend.app.core.deps import get_current_user
from backend.app.schemas.dashboard import DashboardMetricsResponse, TimeSeriesData

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])

@router.get("/metrics", response_model=DashboardMetricsResponse)
async def get_dashboard_metrics(
    project_id: Optional[str] = None,
    target_id: Optional[str] = None,
    assessment_id: Optional[str] = None,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    status: Optional[str] = None,
    days: int = 30,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    # Base filter for findings
    query_conditions = []
    if assessment_id:
        query_conditions.append(Finding.assessment_id == assessment_id)
    if severity:
        query_conditions.append(Finding.severity == severity)
    if category:
        query_conditions.append(Finding.category == category)
    if status:
        query_conditions.append(Finding.status == status)

    date_threshold = datetime.now(timezone.utc) - timedelta(days=days)
    query_conditions.append(Finding.created_at >= date_threshold)

    # We will compute the counts manually using group by to optimize queries
    def apply_joins_and_filters(stmt):
        if project_id or target_id:
            stmt = stmt.join(Assessment, Finding.assessment_id == Assessment.id)
            if project_id:
                stmt = stmt.where(Assessment.project_id == project_id)
            if target_id:
                stmt = stmt.where(Assessment.target_id == target_id)
        return stmt.where(and_(*query_conditions))

    # 1. Severity Distribution
    sev_stmt = apply_joins_and_filters(select(Finding.severity, func.count(Finding.id)).group_by(Finding.severity))
    sev_res = await db.execute(sev_stmt)
    severity_distribution = {row[0]: row[1] for row in sev_res.all()}

    # Risk Overview
    risk_overview = {
        "CRITICAL": severity_distribution.get("CRITICAL", 0),
        "HIGH": severity_distribution.get("HIGH", 0),
        "MEDIUM": severity_distribution.get("MEDIUM", 0),
        "LOW": severity_distribution.get("LOW", 0),
        "INFORMATIONAL": severity_distribution.get("INFORMATIONAL", 0)
    }

    # 2. OWASP Distribution
    owasp_stmt = apply_joins_and_filters(select(Finding.category, func.count(Finding.id)).group_by(Finding.category))
    owasp_res = await db.execute(owasp_stmt)
    owasp_distribution = {row[0]: row[1] for row in owasp_res.all() if row[0]}

    # 3. Validation Distribution
    val_stmt = apply_joins_and_filters(select(Finding.status, func.count(Finding.id)).group_by(Finding.status))
    val_res = await db.execute(val_stmt)
    validation_distribution = {row[0]: row[1] for row in val_res.all()}

    # 4. Remediation Distribution
    rem_stmt = apply_joins_and_filters(select(Finding.remediation_status, func.count(Finding.id)).group_by(Finding.remediation_status))
    rem_res = await db.execute(rem_stmt)
    remediation_distribution = {row[0]: row[1] for row in rem_res.all()}

    # 5. Retest Distribution
    # This comes from the Retest table
    retest_conds = [Retest.tested_at >= date_threshold]
    retest_stmt = select(Retest.retest_result, func.count(Retest.id)).where(and_(*retest_conds)).group_by(Retest.retest_result)
    if project_id or target_id:
        retest_stmt = retest_stmt.join(Finding, Retest.finding_id == Finding.id).join(Assessment, Finding.assessment_id == Assessment.id)
        if project_id:
            retest_stmt = retest_stmt.where(Assessment.project_id == project_id)
        if target_id:
            retest_stmt = retest_stmt.where(Assessment.target_id == target_id)

    retest_res = await db.execute(retest_stmt)
    retest_distribution = {row[0]: row[1] for row in retest_res.all() if row[0]}

    # 6. Assessment History (Time Series)
    date_expr = func.date(Assessment.created_at)

    assess_conds = [Assessment.created_at >= date_threshold]
    if project_id:
        assess_conds.append(Assessment.project_id == project_id)
    if target_id:
        assess_conds.append(Assessment.target_id == target_id)

    assess_stmt = select(date_expr, func.count(Assessment.id)).where(and_(*assess_conds)).group_by(date_expr).order_by(date_expr)
    assess_res = await db.execute(assess_stmt)
    
    assessment_history = [TimeSeriesData(date=str(row[0]), count=row[1]) for row in assess_res.all()]

    return DashboardMetricsResponse(
        risk_overview=risk_overview,
        severity_distribution=severity_distribution,
        owasp_distribution=owasp_distribution,
        validation_distribution=validation_distribution,
        remediation_distribution=remediation_distribution,
        retest_distribution=retest_distribution,
        assessment_history=assessment_history
    )

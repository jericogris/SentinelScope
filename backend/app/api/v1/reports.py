"""
Reports API Router
Generates executive summaries, aggregate risk metrics, and Markdown/HTML/PDF reports.
Enforces role-based permissions (REPORTS_VIEW required).
"""
from fastapi import APIRouter, Depends, HTTPException, status, Response
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from backend.app.core.database import get_db
from backend.app.models.assessment import Assessment
from backend.app.models.target import Target
from backend.app.models.finding import Finding
from backend.app.models.user import User
from backend.app.core.deps import require_permission
from backend.app.core.permissions import Permission
from assessment_engine.reporting.report_generator import ReportGenerator

router = APIRouter()

async def _get_report_context(assessment_id: str, db: AsyncSession):
    result = await db.execute(select(Assessment).where(Assessment.id == assessment_id))
    assessment = result.scalar_one_or_none()
    if not assessment:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")

    target_res = await db.execute(select(Target).where(Target.id == assessment.target_id))
    target = target_res.scalar_one_or_none()

    findings_res = await db.execute(select(Finding).where(Finding.assessment_id == assessment_id))
    findings = findings_res.scalars().all()

    target_info = {
        "id": target.id if target else "",
        "name": target.name if target else "Unknown Target",
        "target_url": target.target_url if target else "Unknown URL",
    }
    
    assessment_info = {
        "id": assessment.id,
        "status": assessment.status,
        "profile": assessment.profile,
        "started_at": assessment.started_at.isoformat() if assessment.started_at else None,
        "completed_at": assessment.completed_at.isoformat() if assessment.completed_at else None,
        "findings_count": assessment.findings_count
    }

    return target_info, assessment_info, findings


@router.get("/reports/{assessment_id}", tags=["Reports"])
async def get_report_summary(
    assessment_id: str,
    current_user: User = Depends(require_permission(Permission.REPORTS_VIEW)),
    db: AsyncSession = Depends(get_db)
):
    """Returns structured JSON assessment report with executive summary."""
    target_info, assessment_info, findings = await _get_report_context(assessment_id, db)
    data = ReportGenerator._prepare_data(target_info, assessment_info, findings)
    data["executive_summary"] = {
        "aggregate_risk_score": data.get("risk_score", 0.0),
        "total_findings": len(findings),
        "severity_summary": data.get("severity_summary", {}),
        "owasp_distribution": data.get("owasp_distribution", {}),
        "stats": data.get("stats", {})
    }
    return data


@router.get("/reports/{assessment_id}/json", tags=["Reports"])
async def get_report_json(
    assessment_id: str,
    current_user: User = Depends(require_permission(Permission.REPORTS_VIEW)),
    db: AsyncSession = Depends(get_db)
):
    """Returns structured JSON assessment report."""
    target_info, assessment_info, findings = await _get_report_context(assessment_id, db)
    json_text = ReportGenerator.generate_json(target_info, assessment_info, findings)
    return Response(
        content=json_text,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="sentinelscope-report-{assessment_id[:8]}.json"'
        }
    )


@router.get("/reports/{assessment_id}/markdown", tags=["Reports"])
async def get_report_markdown(
    assessment_id: str,
    current_user: User = Depends(require_permission(Permission.REPORTS_VIEW)),
    db: AsyncSession = Depends(get_db)
):
    """Returns downloadable developer-friendly Markdown security report."""
    target_info, assessment_info, findings = await _get_report_context(assessment_id, db)
    markdown_text = ReportGenerator.generate_markdown(target_info, assessment_info, findings)

    return Response(
        content=markdown_text,
        media_type="text/markdown",
        headers={
            "Content-Disposition": f'attachment; filename="sentinelscope-report-{assessment_id[:8]}.md"'
        }
    )


@router.get("/reports/{assessment_id}/html", tags=["Reports"])
async def get_report_html(
    assessment_id: str,
    current_user: User = Depends(require_permission(Permission.REPORTS_VIEW)),
    db: AsyncSession = Depends(get_db)
):
    """Returns downloadable HTML security report."""
    target_info, assessment_info, findings = await _get_report_context(assessment_id, db)
    html_text = ReportGenerator.generate_html(target_info, assessment_info, findings)

    return Response(
        content=html_text,
        media_type="text/html",
        headers={
            "Content-Disposition": f'attachment; filename="sentinelscope-report-{assessment_id[:8]}.html"'
        }
    )


@router.get("/reports/{assessment_id}/pdf", tags=["Reports"])
async def get_report_pdf(
    assessment_id: str,
    current_user: User = Depends(require_permission(Permission.REPORTS_VIEW)),
    db: AsyncSession = Depends(get_db)
):
    """Returns downloadable PDF security report."""
    target_info, assessment_info, findings = await _get_report_context(assessment_id, db)
    pdf_bytes = ReportGenerator.generate_pdf(target_info, assessment_info, findings)

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="sentinelscope-report-{assessment_id[:8]}.pdf"'
        }
    )


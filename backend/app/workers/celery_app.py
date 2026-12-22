"""
Celery Application Definition
"""
import asyncio
from celery import Celery
from backend.app.core.config import settings

celery_app = Celery(
    "sentinelscope",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
)


@celery_app.task(name="tasks.run_assessment")
def run_celery_assessment(assessment_id: str):
    """Celery task entry point."""
    from backend.app.workers.dispatcher import run_assessment_pipeline
    asyncio.run(run_assessment_pipeline(assessment_id))

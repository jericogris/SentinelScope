"""
Assessment SQLAlchemy Model
Represents a security assessment execution against an authorized target.
"""
import uuid
from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import String, DateTime, JSON, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship
from backend.app.core.database import Base
from shared.enums import AssessmentStatus, AssessmentProfile


def utcnow():
    return datetime.now(timezone.utc)


class Assessment(Base):
    __tablename__ = "assessments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=True, index=True
    )
    target_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    started_by: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    status: Mapped[str] = mapped_column(
        String(50), default=AssessmentStatus.READY_FOR_ASSESSMENT.value, nullable=False
    )
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    configuration: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    scope: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    authorization_state: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)

    # Additional audit & summary fields
    profile: Mapped[str] = mapped_column(String(50), default=AssessmentProfile.FULL_AUDIT.value)
    surface_data: Mapped[dict] = mapped_column(JSON, default=dict)
    findings_count: Mapped[dict] = mapped_column(
        JSON,
        default=lambda: {
            "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0
        }
    )
    error_message: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    # Relationships
    project = relationship("Project", back_populates="assessments")
    target = relationship("Target", back_populates="assessments")
    starter = relationship("User", foreign_keys=[started_by])
    findings = relationship("Finding", back_populates="assessment", cascade="all, delete-orphan")

    def __init__(self, **kwargs):
        super().__init__(**kwargs)

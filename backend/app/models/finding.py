"""
Finding SQLAlchemy Model
Represents an identified security vulnerability or misconfiguration.
"""
import uuid
from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import String, Float, DateTime, JSON, Text, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.ext.hybrid import hybrid_property
from backend.app.core.database import Base
from shared.enums import (
    SeverityLevel,
    FindingStatus,
    RemediationStatus,
    OWASPCategory,
    FindingConfidence,
)


def utcnow():
    return datetime.now(timezone.utc)


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    assessment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(50), default=SeverityLevel.LOW.value, nullable=False)
    confidence: Mapped[str] = mapped_column(String(50), default=FindingConfidence.HIGH.value, nullable=False)
    category: Mapped[str] = mapped_column(
        String(100), default=OWASPCategory.A05_SECURITY_MISCONFIGURATION.value, nullable=False
    )
    rule_id: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    asvs_control: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    cvss_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    status: Mapped[str] = mapped_column(String(50), default=FindingStatus.POTENTIAL_WEAKNESS.value, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    # Detailed audit, reproduction, and verification attributes
    cvss_vector: Mapped[str] = mapped_column(String(100), default="")
    remediation_status: Mapped[str] = mapped_column(String(50), default=RemediationStatus.OPEN.value, nullable=False)
    affected_endpoint: Mapped[str] = mapped_column(String(1024), default="", nullable=False)
    remediation_code_snippet: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    evidence: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    verification: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    validation: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)

    # Relationships
    assessment = relationship("Assessment", back_populates="findings")
    evidence_items = relationship("Evidence", back_populates="finding", cascade="all, delete-orphan")
    retests = relationship("Retest", back_populates="finding", cascade="all, delete-orphan")

    def __init__(self, **kwargs):
        if "owasp_category" in kwargs and "category" not in kwargs:
            kwargs["category"] = kwargs.pop("owasp_category")
        elif "owasp_category" in kwargs and "category" in kwargs:
            kwargs.pop("owasp_category")
        if "remediation_advice" in kwargs and "remediation" not in kwargs:
            kwargs["remediation"] = kwargs.pop("remediation_advice")
        if "validation_result" in kwargs and "validation" not in kwargs:
            kwargs["validation"] = kwargs.pop("validation_result")
        elif "remediation_advice" in kwargs and "remediation" in kwargs:
            kwargs.pop("remediation_advice")
        super().__init__(**kwargs)

    @hybrid_property
    def owasp_category(self) -> str:
        return self.category

    @owasp_category.setter
    def owasp_category(self, value: str) -> None:
        self.category = value

    @hybrid_property
    def remediation_advice(self) -> str:
        return self.remediation

    @remediation_advice.setter
    def remediation_advice(self, value: str) -> None:
        self.remediation = value

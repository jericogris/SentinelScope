"""
Evidence SQLAlchemy Model
Stores sanitized and encrypted forensic artifacts, requests, and proofs for findings.
Enforces strict redaction of sensitive credentials, tokens, and cookies before persistence.
"""
import uuid
from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import String, DateTime, JSON, Text, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship
from backend.app.core.database import Base
from backend.app.core.security import sanitize_evidence_data
from shared.enums import EvidenceType


def utcnow():
    return datetime.now(timezone.utc)


class Evidence(Base):
    __tablename__ = "evidence"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    type: Mapped[str] = mapped_column(String(50), default=EvidenceType.HTTP_TRAFFIC.value, nullable=False)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    sanitized_data: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    screenshot_path: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    request_reference: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    response_reference: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    # Relationships
    finding = relationship("Finding", back_populates="evidence_items")

    def __init__(self, **kwargs):
        if "sanitized_data" in kwargs and kwargs["sanitized_data"]:
            kwargs["sanitized_data"] = sanitize_evidence_data(kwargs["sanitized_data"])
        super().__init__(**kwargs)

"""
Retest SQLAlchemy Model
Records verification and re-test history for security findings.
"""
import uuid
from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import String, DateTime, Text, ForeignKey, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship
from backend.app.core.database import Base


def utcnow():
    return datetime.now(timezone.utc)


class Retest(Base):
    __tablename__ = "retests"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    previous_status: Mapped[str] = mapped_column(String(50), nullable=False)
    current_status: Mapped[str] = mapped_column(String(50), nullable=False)
    tested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    retest_result: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    evidence: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)

    # Relationships
    finding = relationship("Finding", back_populates="retests")

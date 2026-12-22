"""
Target SQLAlchemy Model
Defines scope boundaries, authorized domains, environment, and ownership.
"""
import uuid
from datetime import datetime, timezone
from typing import Optional, List
from sqlalchemy import String, Boolean, DateTime, JSON, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.ext.hybrid import hybrid_property
from backend.app.core.database import Base
from shared.enums import EnvironmentType, TargetAuthorizationStatus


def utcnow():
    return datetime.now(timezone.utc)


class Target(Base):
    __tablename__ = "targets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=True, index=True
    )
    owner_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    base_url: Mapped[str] = mapped_column(String(1024), nullable=False)
    environment: Mapped[str] = mapped_column(
        String(50), default=EnvironmentType.STAGING.value, nullable=False
    )
    authorization_status: Mapped[str] = mapped_column(
        String(50), default=TargetAuthorizationStatus.APPROVED.value, nullable=False
    )
    allowed_domains: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    url_prefixes: Mapped[list] = mapped_column(JSON, default=list)
    excluded_paths: Mapped[list] = mapped_column(JSON, default=list)
    assessment_scope: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    authorization_contact: Mapped[str] = mapped_column(String(255), default="")
    authorization_confirmed: Mapped[bool] = mapped_column(Boolean, default=True)
    authorization_token: Mapped[str] = mapped_column(String(64), default=lambda: uuid.uuid4().hex)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    # Relationships
    project = relationship("Project", back_populates="targets")
    owner = relationship("User", foreign_keys=[owner_id])
    endpoints = relationship("Endpoint", back_populates="target", cascade="all, delete-orphan")
    assessments = relationship("Assessment", back_populates="target", cascade="all, delete-orphan")

    def __init__(self, **kwargs):
        if "target_url" in kwargs and "base_url" not in kwargs:
            kwargs["base_url"] = kwargs.pop("target_url")
        elif "base_url" in kwargs and "target_url" in kwargs:
            kwargs.pop("target_url")
        if "authorization_confirmed" in kwargs and "authorization_status" not in kwargs:
            kwargs["authorization_status"] = (
                TargetAuthorizationStatus.APPROVED.value
                if kwargs["authorization_confirmed"]
                else TargetAuthorizationStatus.PENDING.value
            )
        if "assessment_scope" not in kwargs or not kwargs["assessment_scope"]:
            kwargs["assessment_scope"] = {
                "allowed_modes": ["FULL_AUDIT", "SURFACE_DISCOVERY", "HEADERS_AND_SSL", "CORS_AND_COOKIES"],
                "url_prefixes": kwargs.get("url_prefixes", []),
                "excluded_paths": kwargs.get("excluded_paths", []),
            }
        super().__init__(**kwargs)

    @hybrid_property
    def target_url(self) -> str:
        return self.base_url

    @target_url.setter
    def target_url(self, value: str) -> None:
        self.base_url = value

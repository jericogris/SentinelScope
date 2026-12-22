"""
Endpoint SQLAlchemy Model
Represents an attack surface endpoint discovered on an authorized target.
"""
import uuid
from datetime import datetime, timezone
from sqlalchemy import String, Boolean, DateTime, ForeignKey, Integer, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.ext.hybrid import hybrid_property
from backend.app.core.database import Base
from shared.enums import EndpointSource


def utcnow():
    return datetime.now(timezone.utc)


class Endpoint(Base):
    __tablename__ = "endpoints"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    target_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    url: Mapped[str] = mapped_column(String(1024), nullable=False)
    http_method: Mapped[str] = mapped_column(String(16), default="GET", nullable=False)
    source: Mapped[str] = mapped_column(String(50), default=EndpointSource.CRAWLER.value, nullable=False)
    parameters: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    authentication_required: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    content_type: Mapped[str] = mapped_column(String(255), default="text/html", nullable=False)
    status_code: Mapped[int] = mapped_column(Integer, default=200, nullable=False)
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    # Relationships
    target = relationship("Target", back_populates="endpoints")

    def __init__(self, **kwargs):
        if "method" in kwargs and "http_method" not in kwargs:
            kwargs["http_method"] = kwargs.pop("method")
        if "parameters" not in kwargs or kwargs["parameters"] is None:
            kwargs["parameters"] = {}
        if "content_type" not in kwargs or kwargs["content_type"] is None:
            kwargs["content_type"] = "text/html"
        if "status_code" not in kwargs or kwargs["status_code"] is None:
            kwargs["status_code"] = 200
        super().__init__(**kwargs)

    @hybrid_property
    def method(self) -> str:
        return self.http_method

    @method.setter
    def method(self, value: str) -> None:
        self.http_method = value

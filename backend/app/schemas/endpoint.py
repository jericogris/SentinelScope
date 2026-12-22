"""
Endpoint Pydantic Schemas
"""
from typing import Optional
from datetime import datetime
from pydantic import BaseModel, Field, ConfigDict, model_validator
from shared.enums import EndpointSource


class EndpointCreate(BaseModel):
    target_id: str
    url: str = Field(..., max_length=1024)
    http_method: str = Field(default="GET", max_length=16)
    source: EndpointSource = Field(default=EndpointSource.CRAWLER)
    parameters: dict = Field(default_factory=dict)
    authentication_required: bool = False
    content_type: str = Field(default="text/html", max_length=255)
    status_code: int = Field(default=200)

    @model_validator(mode="before")
    @classmethod
    def handle_method_aliases(cls, data):
        if isinstance(data, dict):
            if "method" in data and "http_method" not in data:
                data["http_method"] = data["method"]
        return data


class EndpointResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    target_id: str
    url: str
    http_method: str
    source: str
    parameters: dict = Field(default_factory=dict)
    authentication_required: bool
    content_type: str = "text/html"
    status_code: int = 200
    discovered_at: datetime

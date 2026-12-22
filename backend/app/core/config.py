"""
Application Configuration and Settings
"""
from typing import Any, List, Union
from pydantic_settings import BaseSettings
from pydantic import field_validator
import json


class Settings(BaseSettings):
    APP_NAME: str = "SentinelScope"
    APP_ENV: str = "development"
    DEBUG: bool = True
    SECRET_KEY: str = "sentinel-local-dev-secret-key-32-chars-minimum-2026"
    API_V1_STR: str = "/api/v1"

    # CORS
    ALLOWED_ORIGINS: Union[str, List[str]] = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:8000",
    ]

    @field_validator("ALLOWED_ORIGINS", mode="before")
    @classmethod
    def parse_allowed_origins(cls, v: Any) -> List[str]:
        """Accept JSON array strings or comma-separated origin lists."""
        if isinstance(v, str):
            s = v.strip()
            if s.startswith("["):
                return json.loads(s)
            return [origin.strip() for origin in s.split(",") if origin.strip()]
        return v

    # Networking
    BACKEND_HOST: str = "0.0.0.0"
    BACKEND_PORT: int = 8000

    # Database
    DATABASE_URL: str = "sqlite+aiosqlite:///./sentinelscope.db"

    @field_validator("DATABASE_URL", mode="before")
    @classmethod
    def normalize_database_url(cls, v: Any) -> Any:
        """Convert standard postgres:// or postgresql:// URLs to asyncpg dialect."""
        if isinstance(v, str):
            if v.startswith("postgres://"):
                return "postgresql+asyncpg://" + v[len("postgres://"):]
            if v.startswith("postgresql://"):
                return "postgresql+asyncpg://" + v[len("postgresql://"):]
        return v

    # Worker / Celery
    USE_CELERY: bool = False
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/0"

    # Engine configs
    STRICT_SCOPE_ENFORCEMENT: bool = True
    MAX_CRAWL_DEPTH: int = 3
    MAX_CONCURRENT_REQUESTS: int = 5
    REQUEST_TIMEOUT_SECONDS: int = 10
    DEFAULT_USER_AGENT: str = "SentinelScope-Security-Audit/1.0 (+authorized-security-assessment)"

    model_config = {
        "env_file": ".env",
        "extra": "allow"
    }


settings = Settings()

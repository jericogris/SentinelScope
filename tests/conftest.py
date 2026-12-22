"""
Pytest Fixtures for SentinelScope Backend and Assessment Engine Tests
"""
import sys
import os
import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession

# Add workspace roots to sys.path
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.abspath(os.path.join(CURRENT_DIR, ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

ASSESSMENT_ENGINE_DIR = os.path.join(PROJECT_ROOT, "assessment-engine")
if ASSESSMENT_ENGINE_DIR not in sys.path:
    sys.path.insert(0, ASSESSMENT_ENGINE_DIR)

from backend.app.core.database import Base, get_db
from backend.app.core.deps import get_current_user
from backend.app.models.user import User
from backend.app.core.security import hash_password
from shared.enums import UserRole
from backend.app.main import app

TEST_DB_URL = "sqlite+aiosqlite:///:memory:"

test_engine = create_async_engine(
    TEST_DB_URL,
    connect_args={"check_same_thread": False},
    future=True,
)

TestingSessionLocal = async_sessionmaker(
    bind=test_engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)


@pytest_asyncio.fixture(scope="function")
async def db_session():
    """Provides a clean in-memory database session for each test."""
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with TestingSessionLocal() as session:
        yield session
        await session.rollback()

    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


@pytest_asyncio.fixture(scope="function")
async def client(db_session: AsyncSession):
    """Provides an AsyncClient connected to the FastAPI application with test database override and default admin auth."""
    # Create default test admin user in session
    test_user = User(
        name="Test Default Admin",
        email="testadmin@sentinel.internal",
        role=UserRole.ADMIN.value,
        password_hash=hash_password("DefaultTestSecret123!"),
    )
    db_session.add(test_user)
    await db_session.flush()

    async def override_get_db():
        yield db_session

    async def override_get_current_user():
        return test_user

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_current_user] = override_get_current_user

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac
    app.dependency_overrides.clear()


@pytest_asyncio.fixture(scope="function")
async def unauthenticated_client(db_session: AsyncSession):
    """Provides an unauthenticated AsyncClient without user overrides for testing raw auth flows."""
    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    # Ensure get_current_user is NOT overridden
    app.dependency_overrides.pop(get_current_user, None)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac
    app.dependency_overrides.clear()

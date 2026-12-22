"""
Database connection and session factory using SQLAlchemy 2.0 Async
"""
from typing import AsyncGenerator
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import DeclarativeBase
from backend.app.core.config import settings


class Base(DeclarativeBase):
    pass


# Configure engine options based on dialect
connect_args = {}
if "sqlite" in settings.DATABASE_URL:
    connect_args["check_same_thread"] = False

engine = create_async_engine(
    settings.DATABASE_URL,
    echo=False,
    future=True,
    connect_args=connect_args,
)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency for yielding database session."""
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


async def init_db():
    """Initializes tables in database and seeds demo target."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    
    # Seed demo target
    from backend.app.models.user import User
    from backend.app.models.project import Project
    from backend.app.models.target import Target
    from shared.enums import UserRole
    from backend.app.core.security import hash_password
    
    async with AsyncSessionLocal() as session:
        # Check if user exists, if not create demo admin
        from sqlalchemy import select
        result = await session.execute(select(User).where(User.email == "demo@sentinelscope.local"))
        user = result.scalars().first()
        
        if not user:
            user = User(
                email="demo@sentinelscope.local",
                name="Demo Admin",
                role=UserRole.ADMIN.value,
                password_hash=hash_password("SentinelDemo123!")
            )
            session.add(user)
            
        result = await session.execute(select(User).where(User.email == "admin@sentinel.internal"))
        admin_user = result.scalars().first()
        if not admin_user:
            admin_user = User(
                email="admin@sentinel.internal",
                name="System Admin",
                role=UserRole.ADMIN.value,
                password_hash=hash_password("SentinelAdmin!2026")
            )
            session.add(admin_user)

        # Seed Viewer User (ViewerAccess*2026)
        result = await session.execute(select(User).where(User.email == "viewer@sentinel.internal"))
        viewer_user = result.scalars().first()
        if not viewer_user:
            viewer_user = User(
                email="viewer@sentinel.internal",
                name="Guest Viewer",
                role=UserRole.VIEWER.value,
                password_hash=hash_password("ViewerAccess*2026")
            )
            session.add(viewer_user)

        # Seed Analyst User (AnalystSecurity!2026)
        result = await session.execute(select(User).where(User.email == "analyst@sentinel.internal"))
        analyst_user = result.scalars().first()
        if not analyst_user:
            analyst_user = User(
                email="analyst@sentinel.internal",
                name="Security Analyst",
                role=UserRole.SECURITY_ANALYST.value,
                password_hash=hash_password("AnalystSecurity!2026")
            )
            session.add(analyst_user)

        # Seed Developer User (DeveloperPass#2026)
        result = await session.execute(select(User).where(User.email == "dev@sentinel.internal"))
        dev_user = result.scalars().first()
        if not dev_user:
            dev_user = User(
                email="dev@sentinel.internal",
                name="Lead Developer",
                role=UserRole.DEVELOPER.value,
                password_hash=hash_password("DeveloperPass#2026")
            )
            session.add(dev_user)
            
        await session.commit()
        await session.refresh(user)

        # Check if project exists
        result = await session.execute(select(Project).where(Project.name == "Demo Project"))
        project = result.scalars().first()
        if not project:
            project = Project(
                name="Demo Project",
                description="Local testing and demonstration project",
                owner_id=user.id
            )
            session.add(project)
            await session.commit()
            await session.refresh(project)
        
        # Check if target exists
        result = await session.execute(select(Target).where(Target.name == "SentinelScope Demo Target"))
        target = result.scalars().first()
        if not target:
            target = Target(
                project_id=project.id,
                owner_id=user.id,
                name="SentinelScope Demo Target",
                base_url="http://demo-target:8080",
                allowed_domains=["demo-target"],
                authorization_contact="demo@sentinelscope.local",
                authorization_confirmed=True
            )
            session.add(target)
            await session.commit()

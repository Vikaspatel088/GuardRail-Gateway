"""Test configuration, fixtures, and database lifecycle."""

import asyncio
import contextlib
import os
from collections.abc import AsyncGenerator

import fakeredis.aioredis
import pytest
import pytest_asyncio
import redis.asyncio as aioredis
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

import gateway.storage.db as gateway_db
import gateway.storage.redis as gateway_redis
from gateway.config import settings
from gateway.main import app
from gateway.middleware.auth import generate_api_key
from gateway.storage.db import get_db
from gateway.storage.models import ApiKey, Base

# Real external services configuration
PG_DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+asyncpg://postgres:password@localhost:5432/guardrail_gateway",
)
REAL_REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")

pg_engine = create_async_engine(PG_DATABASE_URL, echo=False, poolclass=NullPool)
pg_session_factory = async_sessionmaker(
    bind=pg_engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)

# Configure unit test in-memory overrides
TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"
TEST_ADMIN_TOKEN = "gr_admin_test_secret_token_12345"

test_engine = create_async_engine(TEST_DATABASE_URL, echo=False)
test_session_factory = async_sessionmaker(
    bind=test_engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)


@pytest.fixture(scope="session")
def event_loop() -> AsyncGenerator[asyncio.AbstractEventLoop, None]:
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest_asyncio.fixture(autouse=True)
async def setup_test_db() -> AsyncGenerator[None, None]:
    """Create all tables in memory before each test and drop them after."""
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


@pytest_asyncio.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    """Provide an isolated database session for tests."""
    async with test_session_factory() as session:
        yield session


@pytest_asyncio.fixture(autouse=True)
async def mock_redis_environment(monkeypatch: pytest.MonkeyPatch) -> AsyncGenerator[None, None]:
    """Use fakeredis for async Redis operations in tests."""
    fake_redis = fakeredis.aioredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr(gateway_redis, "redis_client", fake_redis)
    monkeypatch.setattr(gateway_db, "engine", test_engine)
    monkeypatch.setattr(settings, "admin_token", TEST_ADMIN_TOKEN)
    yield
    await fake_redis.aclose()


@pytest_asyncio.fixture
async def override_get_db() -> AsyncGenerator[None, None]:
    """Override FastAPI get_db dependency to point to the test database."""

    async def _test_get_db() -> AsyncGenerator[AsyncSession, None]:
        async with test_session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _test_get_db
    yield
    app.dependency_overrides.pop(get_db, None)


@pytest_asyncio.fixture
async def test_client(override_get_db: None) -> AsyncGenerator[AsyncClient, None]:
    """Provide an HTTPX AsyncClient bound to the FastAPI application via ASGITransport."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client


@pytest_asyncio.fixture
async def active_api_key(db_session: AsyncSession) -> tuple[ApiKey, str]:
    """Create and persist a valid, active API key returning (ApiKeyModel, plaintext_key)."""
    plaintext, key_hash, prefix = generate_api_key()
    key_record = ApiKey(
        name="Test Standard Key",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=100,
        burst=20,
        monthly_budget_usd=50.0,
        allowed_models=["*"],
        pii_mode="mask",
        injection_mode="block",
        restore_pii=False,
        active=True,
    )
    db_session.add(key_record)
    await db_session.commit()
    await db_session.refresh(key_record)
    return key_record, plaintext


@pytest_asyncio.fixture
async def revoked_api_key(db_session: AsyncSession) -> tuple[ApiKey, str]:
    """Create and persist a revoked API key."""
    plaintext, key_hash, prefix = generate_api_key()
    key_record = ApiKey(
        name="Test Revoked Key",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=100,
        burst=20,
        monthly_budget_usd=50.0,
        allowed_models=["*"],
        active=False,
    )
    db_session.add(key_record)
    await db_session.commit()
    await db_session.refresh(key_record)
    return key_record, plaintext


@pytest_asyncio.fixture
async def pg_session() -> AsyncGenerator[AsyncSession, None]:
    """Provide an isolated database session connected to real PostgreSQL 18."""
    async with pg_session_factory() as session:
        yield session
        await session.rollback()
        await session.execute(
            text(
                "TRUNCATE TABLE requests, request_payloads, spend_monthly, admin_events, api_keys RESTART IDENTITY CASCADE;"
            )
        )
        await session.commit()


@pytest_asyncio.fixture
async def pg_test_client(monkeypatch: pytest.MonkeyPatch) -> AsyncGenerator[AsyncClient, None]:
    """Provide an HTTPX AsyncClient where get_db points to real PostgreSQL 18 and Redis is mocked/real."""

    async def _pg_get_db() -> AsyncGenerator[AsyncSession, None]:
        async with pg_session_factory() as session:
            try:
                yield session
            finally:
                await session.close()

    app.dependency_overrides[get_db] = _pg_get_db

    # Test genuine Redis health first (rejects FakeRedis/TcpFakeServer); fallback cleanly in local mode
    real_redis_available = False
    try:
        probe = aioredis.from_url(REAL_REDIS_URL, socket_timeout=0.3, socket_connect_timeout=0.3)
        await probe.ping()
        info = await probe.info("server")
        await probe.aclose()
        real_redis_available = isinstance(info, dict) and bool(info.get("redis_version"))
    except Exception:
        real_redis_available = False

    if real_redis_available:
        redis_instance = aioredis.from_url(
            REAL_REDIS_URL, max_connections=300, decode_responses=True
        )
    else:
        redis_instance = fakeredis.aioredis.FakeRedis(decode_responses=True)

    monkeypatch.setattr(gateway_redis, "redis_client", redis_instance)
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client
    app.dependency_overrides.pop(get_db, None)
    with contextlib.suppress(Exception):
        await redis_instance.flushdb()
    await redis_instance.aclose()
    # Cleanup PG tables after client usage
    async with pg_session_factory() as cleanup_session:
        await cleanup_session.execute(
            text(
                "TRUNCATE TABLE requests, request_payloads, spend_monthly, admin_events, api_keys RESTART IDENTITY CASCADE;"
            )
        )
        await cleanup_session.commit()


@pytest_asyncio.fixture
async def real_redis() -> AsyncGenerator[aioredis.Redis, None]:
    """Provide a genuine Redis client if running, else FakeRedis fallback for local non-real-Redis suites."""
    try:
        probe = aioredis.from_url(REAL_REDIS_URL, socket_timeout=0.3, socket_connect_timeout=0.3)
        await probe.ping()
        info = await probe.info("server")
        await probe.aclose()
        if not isinstance(info, dict) or not info.get("redis_version"):
            raise RuntimeError("FakeRedis/non-Redis endpoint detected")
        client = aioredis.from_url(REAL_REDIS_URL, max_connections=300, decode_responses=True)
    except Exception:
        client = fakeredis.aioredis.FakeRedis(decode_responses=True)

    yield client
    with contextlib.suppress(Exception):
        await client.flushdb()
    await client.aclose()

import os
from collections.abc import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.exc import OperationalError

from app.api import health
from app.main import app


@pytest_asyncio.fixture
async def client() -> AsyncIterator[AsyncClient]:
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://127.0.0.1:8000"
    ) as test_client:
        yield test_client


@pytest.mark.asyncio
async def test_health_without_database(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unexpected_session() -> None:
        pytest.fail("Liveness must not open a database session")

    monkeypatch.setattr(health, "create_session", unexpected_session)
    response = await client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


@pytest.mark.asyncio
async def test_database_health_when_connection_fails(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unavailable_session() -> None:
        raise OperationalError("SELECT 1", None, OSError("fake-secret"))

    monkeypatch.setattr(health, "create_session", unavailable_session)
    response = await client.get("/health/db")

    assert response.status_code == 503
    assert response.json() == {"status": "unavailable"}


@pytest.mark.skipif(
    os.environ.get("TEST_POSTGRES") != "1",
    reason="Set TEST_POSTGRES=1 to run against a configured PostgreSQL instance",
)
@pytest.mark.asyncio
async def test_database_health_with_postgres(client: AsyncClient) -> None:
    response = await client.get("/health/db")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}

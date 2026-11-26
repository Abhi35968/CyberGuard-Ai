import json
import os
from collections.abc import AsyncIterator, Iterator
from hashlib import sha256
from pathlib import Path
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from alembic import command
from alembic.config import Config
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import create_engine, event, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.core.config import get_settings
from app.db import session
from app.db.base import Base
from app.main import app
from app.models.inventory import Component, DependencyEdge, Scan
from app.services.inventory import store_inventory
from app.services.sbom import parse_sbom

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "sboms"
BACKEND = Path(__file__).resolve().parents[1]
APP = {
    "name": "Storefront",
    "description": "Customer-facing storefront",
    "criticality": "high",
    "environment": "production",
    "internet_exposed": True,
}
API = "/api/v1"


@pytest.fixture
def inventory_db() -> Iterator[Session]:
    # Test-only in-memory database with the same relational constraints enabled.
    engine = create_engine(
        "sqlite://",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _record) -> None:
        connection.execute("PRAGMA foreign_keys = ON")

    Base.metadata.create_all(engine)
    try:
        with Session(engine, expire_on_commit=False) as db:
            app.dependency_overrides[session.get_session] = lambda: db
            try:
                yield db
            finally:
                app.dependency_overrides.pop(session.get_session)
    finally:
        engine.dispose()


@pytest_asyncio.fixture
async def client(inventory_db: Session) -> AsyncIterator[AsyncClient]:
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://127.0.0.1:8000") as http:
        yield http


async def create_application(client: AsyncClient) -> str:
    response = await client.post(f"{API}/applications", json=APP)
    assert response.status_code == 201, response.text
    return response.json()["id"]


async def upload(
    client: AsyncClient, application_id: str, content: bytes, filename: str = "sbom.json"
) -> Response:
    return await client.post(
        f"{API}/scans/upload/{application_id}",
        files={"file": (filename, content, "application/json")},
    )


@pytest.mark.asyncio
async def test_upload_and_retrieve_inventory(client: AsyncClient) -> None:
    application_id = await create_application(client)
    assert (await client.get(f"{API}/applications")).json()[0]["id"] == application_id
    assert (await client.get(f"{API}/applications/{application_id}")).json()["name"] == APP["name"]

    content = (FIXTURES / "storefront.cdx.json").read_bytes()
    response = await upload(client, application_id, content, "storefront.cdx.json")
    assert response.status_code == 201, response.text
    result = response.json()
    scan_url = f"{API}/scans/{result['scan_id']}"
    assert result["status"] == "completed"
    summary = (await client.get(f"{scan_url}/summary")).json()
    assert summary == result["summary"]
    assert summary["total_components"] == 3
    assert summary["total_dependency_edges"] == 3
    assert summary["ecosystem_distribution"] == {"npm": 3}
    assert summary["direct_dependency_count"] == 2
    assert summary["transitive_dependency_count"] == 1
    assert summary["warnings"] == []

    scan = (await client.get(scan_url)).json()
    assert scan["upload_hash"] == sha256(content).hexdigest()
    assert scan["original_filename"] == "storefront.cdx.json"
    assert scan["completed_at"] is not None

    first = (await client.get(f"{scan_url}/components", params={"limit": 1})).json()
    rest = (await client.get(f"{scan_url}/components", params={"offset": 1})).json()
    all_components = first["items"] + rest["items"]
    assert first["total"] == 3 and len(first["items"]) == 1 and len(rest["items"]) == 2
    scoped = next(item for item in all_components if item["bom_ref"] == "ui-kit")
    assert scoped["name"] == "@demo/ui-kit"
    assert scoped["scope"] == "required"
    assert scoped["metadata_json"]["supplier"]["name"] == "Demo Engineering"
    assert scoped["metadata_json"]["licenses"] == [{"license": {"id": "MIT"}}]

    dependencies = (await client.get(f"{scan_url}/dependencies")).json()
    assert {(item["source_bom_ref"], item["target_bom_ref"]) for item in dependencies["items"]} == {
        ("storefront", "ui-kit"), ("storefront", "react"), ("ui-kit", "helper"),
    }
    assert all(item["relationship"] == "depends_on" for item in dependencies["items"])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("invalid_json", "Invalid JSON"),
        ("format", "Unsupported SBOM format"),
        ("version", "Unsupported CycloneDX version"),
        ("schema", "schema validation failed"),
        ("duplicate", "Duplicate component BOM reference"),
        ("missing_target", "Unresolved dependency target"),
        ("missing_source", "Unresolved dependency source"),
        ("empty_inventory", "no inventory components"),
        ("empty_file", "file is empty"),
        ("non_exact", "exact npm SemVer"),
        ("purl_null", "Package URL contains a null character"),
    ],
)
async def test_invalid_upload_leaves_no_scan(
    client: AsyncClient, inventory_db: Session, case: str, expected: str
) -> None:
    application_id = await create_application(client)
    document = json.loads((FIXTURES / "order-worker.cdx.json").read_bytes())
    if case == "format":
        document["bomFormat"] = "SPDX"
    elif case == "version":
        document["specVersion"] = "1.7"
    elif case == "schema":
        document["components"][0].pop("type")
    elif case == "duplicate":
        document["components"][1]["bom-ref"] = "lodash"
    elif case == "missing_target":
        document["dependencies"][0]["dependsOn"].append("missing")
    elif case == "missing_source":
        document["dependencies"].append({"ref": "missing"})
    elif case == "empty_inventory":
        document["components"] = []
    elif case == "non_exact":
        document["components"][0].update(version="^4.17.20", purl="pkg:npm/lodash")
    elif case == "purl_null":
        document["components"][0]["purl"] = "pkg:npm/lod%00ash@4.17.20"
    content = {"invalid_json": b"{", "empty_file": b""}.get(case, json.dumps(document).encode())

    response = await upload(client, application_id, content)
    assert response.status_code == 422, response.text
    assert expected in response.json()["detail"]
    assert inventory_db.scalar(select(func.count(Scan.id))) == 0


@pytest.mark.asyncio
async def test_wrong_application_and_upload_limits(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert (await upload(client, str(uuid4()), b"{}")).status_code == 404
    assert (await upload(client, "invalid-id", b"{}")).status_code == 422
    application_id = await create_application(client)
    monkeypatch.setattr(get_settings(), "sbom_max_upload_bytes", 64)
    assert (await upload(client, application_id, b"x" * 65)).status_code == 413

    async def stream():
        yield b'--limit\r\nContent-Disposition: form-data; name="file"; filename="bom.json"\r\n\r\n'
        for _ in range(5):
            yield b"x" * (16 * 1024)
        yield b"\r\n--limit--\r\n"

    response = await client.post(
        f"{API}/scans/upload/{application_id}",
        headers={"Content-Type": "multipart/form-data; boundary=limit"},
        content=stream(),
    )
    assert response.status_code == 413


def test_missing_version_cycles_and_unknown_root() -> None:
    document = json.loads((FIXTURES / "order-worker.cdx.json").read_bytes())
    document["components"][0].pop("version")
    document["components"][0]["purl"] = "pkg:npm/lodash"
    document["dependencies"][1]["dependsOn"] = ["tslib"]
    document["dependencies"][2]["dependsOn"] = ["lodash"]

    result = parse_sbom(json.dumps(document).encode())
    assert result.summary.components_with_missing_versions == 1
    assert result.summary.has_cycles
    assert result.summary.direct_dependency_count == 2
    assert result.summary.transitive_dependency_count == 0

    document["metadata"].pop("component")
    document["dependencies"].pop(0)
    result = parse_sbom(json.dumps(document).encode())
    assert result.summary.direct_dependency_count is None
    assert result.summary.transitive_dependency_count is None
    assert result.summary.has_cycles


@pytest.mark.asyncio
async def test_edges_cannot_cross_scans(client: AsyncClient, inventory_db: Session) -> None:
    application_id = await create_application(client)
    content = (FIXTURES / "order-worker.cdx.json").read_bytes()
    first = await upload(client, application_id, content)
    second = await upload(client, application_id, content)
    assert first.status_code == second.status_code == 201
    scans = list(inventory_db.scalars(select(Scan).order_by(Scan.id)))
    source = inventory_db.scalar(select(Component).where(Component.scan_id == scans[0].id))
    target = inventory_db.scalar(select(Component).where(Component.scan_id == scans[1].id))
    inventory_db.add(
        DependencyEdge(scan_id=scans[0].id, source_component_id=source.id, target_component_id=target.id)
    )
    with pytest.raises(IntegrityError):
        inventory_db.flush()
    inventory_db.rollback()


@pytest.mark.asyncio
async def test_edge_write_error_rolls_back_scan(client: AsyncClient, inventory_db: Session) -> None:
    application_id = await create_application(client)
    sbom = parse_sbom((FIXTURES / "order-worker.cdx.json").read_bytes())
    # Simulate an edge write failure after the scan and components have been flushed.
    def fail_edge_write(*_args: object) -> None:
        raise RuntimeError("Simulated dependency edge write failure")

    event.listen(DependencyEdge, "before_insert", fail_edge_write)
    try:
        with pytest.raises(RuntimeError, match="Simulated dependency edge write failure"):
            store_inventory(inventory_db, UUID(application_id), "fixture.json", sbom)
    finally:
        event.remove(DependencyEdge, "before_insert", fail_edge_write)

    for model in (Scan, Component, DependencyEdge):
        assert inventory_db.scalar(select(func.count()).select_from(model)) == 0


@pytest.mark.skipif(os.environ.get("TEST_POSTGRES") != "1", reason="Requires configured PostgreSQL")
@pytest.mark.asyncio
async def test_postgresql_fresh_migration_and_api_round_trip(monkeypatch: pytest.MonkeyPatch) -> None:
    url = get_settings().database_url
    admin = create_engine(url)
    namespace = f"cg_test_{uuid4().hex}"
    with admin.begin() as connection:
        connection.execute(text(f"CREATE SCHEMA {namespace}"))

    engine = create_engine(url, connect_args={"options": f"-c search_path={namespace}"})
    monkeypatch.setattr(session, "get_engine", lambda: engine)
    config = Config(str(BACKEND / "alembic.ini"))
    try:
        command.upgrade(config, "head")
        command.check(config)
        with Session(engine, expire_on_commit=False) as db:
            app.dependency_overrides[session.get_session] = lambda: db
            try:
                async with AsyncClient(transport=ASGITransport(app=app), base_url="http://127.0.0.1:8000") as http:
                    application_id = await create_application(http)
                    result = await upload(http, application_id, (FIXTURES / "order-worker.cdx.json").read_bytes())
                    assert result.status_code == 201, result.text
                    root = f"{API}/scans/{result.json()['scan_id']}"
                    assert (await http.get(f"{root}/components")).json()["total"] == 2
                    assert (await http.get(f"{root}/dependencies")).json()["total"] == 2
            finally:
                app.dependency_overrides.pop(session.get_session)
        command.downgrade(config, "0005_agentic_investigation")
        command.upgrade(config, "head")
        command.check(config)
        with engine.connect() as connection:
            preserved = connection.execute(text(
                "SELECT name, ecosystem, original_name FROM components WHERE NOT is_root ORDER BY name"
            )).all()
            assert preserved == [("lodash", "npm", None), ("tslib", "npm", None)]
        command.downgrade(config, "0001_baseline")
    finally:
        engine.dispose()
        with admin.begin() as connection:
            connection.execute(text(f"DROP SCHEMA {namespace} CASCADE"))
        admin.dispose()

import json
import os
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from uuid import UUID, uuid4

import httpx
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.db import session
from app.evaluate_risk import compare, replay
from app.main import app
from app.models.inventory import Component, DependencyEdge, Scan
from app.models.risk import RiskAssessment
from app.services.intelligence import analysis, http
from app.services.risk.assess import prioritize
from app.services.risk.impact import InventoryGraph
from app.services.risk.policy import POLICY, ApplicationContext, RiskInputs, normalize_context, score_risk
from test_inventory import API, APP, BACKEND, FIXTURES, inventory_db
from test_vulnerabilities import (
    PRIMARY, SECONDARY, Feeds, advisory, analyze, api, feeds, initialize_scan,
)

BASE = RiskInputs(5.3, 0.2, False, ApplicationContext("medium", "staging", False), 2, 1)


def test_reproducibility_and_bounds() -> None:
    assert score_risk(BASE) == score_risk(BASE)
    assert score_risk(BASE).value == Decimal("29.25")
    minimum = RiskInputs(0, 0, False, ApplicationContext("low", "development", False), 12, 1)
    maximum = RiskInputs(10, 1, True, ApplicationContext("critical", "production", True), 1, 5)
    assert 0 <= score_risk(minimum).value < score_risk(BASE).value
    assert score_risk(maximum).value == 100


def test_missing_scores_and_context_are_visible() -> None:
    context = normalize_context("unclassified", "legacy env", None)
    assert context == ApplicationContext(None, None, None)
    result = score_risk(replace(BASE, cvss=None, epss=None, context=context))
    assert set(result.missing) == {"cvss", "epss", "criticality", "environment", "internet_exposure"}
    by_name = {item.key: item for item in result.factors}
    assert by_name["cvss"].value is None and by_name["cvss"].points == Decimal("12.5")
    assert by_name["epss"].missing and by_name["epss"].points == Decimal("7.5")
    assert "Policy defaults apply to" in result.explanation
    assert normalize_context(" HiGH ", " PROD ", True) == ApplicationContext("high", "production", True)


def test_context_and_dependency_priority_move_in_expected_directions() -> None:
    context = BASE.context
    low = score_risk(replace(BASE, context=replace(context, criticality="low")))
    high = score_risk(replace(BASE, context=replace(context, criticality="high")))
    assert high.value - low.value == Decimal("7")
    production = score_risk(replace(BASE, context=replace(context, environment="production")))
    development = score_risk(replace(BASE, context=replace(context, environment="development")))
    assert production.value > development.value
    exposed = score_risk(replace(BASE, context=replace(context, internet_exposed=True)))
    assert exposed.value - score_risk(BASE).value == Decimal("10")
    direct = score_risk(replace(BASE, dependency_depth=1))
    shared = score_risk(replace(BASE, affected_applications=4))
    assert direct.value - score_risk(BASE).value == Decimal("2")
    assert shared.value - score_risk(BASE).value == Decimal("4")


def test_kev_floors_and_explanation() -> None:
    low = RiskInputs(1, 0, True, ApplicationContext("low", "development", False), 5, 1)
    high = replace(low, context=ApplicationContext("critical", "production", True))
    a, b = score_risk(low), score_risk(high)
    assert (a.value, a.priority) == (65, "high")
    assert (b.value, b.priority) == (80, "critical")
    assert "CISA KEV" in a.explanation and "exposed" in b.explanation
    assert a.factors[-1].key == b.factors[-1].key == "kev_floor"
    assert sum(factor.points for factor in b.factors) == Decimal(80)
    isolated = score_risk(replace(low, kev=False, cvss=9.8))
    assert isolated.value < b.value


def test_versioned_policy_can_change_weights() -> None:
    weights = tuple(
        (key, value + {"cvss": -5, "internet_exposure": 5}.get(key, 0)) for key, value in POLICY.weights
    )
    alternative = replace(POLICY, weights=weights, version="cg-risk-test")
    assert alternative.snapshot()["version"] == "cg-risk-test"
    assert score_risk(BASE, alternative).value != score_risk(BASE).value
    with pytest.raises(ValueError):
        replace(POLICY, weights=(("cvss", 99),))


def make_graph(edges: tuple[tuple[str, str], ...], *, complete: bool = True, root: bool = True):
    scan_id = uuid4()
    scan = Scan(
        id=scan_id, sbom_metadata={"root_bom_ref": "root" if root else None, "dependency_graph_complete": complete},
        summary_json={},
    )
    components = {
        name: Component(id=uuid4(), name=name, bom_ref=name, is_root=name == "root")
        for name in {"root", "a", "b", "target", "independent"}
    }
    inventory = InventoryGraph(scan, list(components.values()), [
        DependencyEdge(scan_id=scan_id, source_component_id=components[u].id, target_component_id=components[v].id)
        for u, v in edges
    ])
    return {name: inventory.trace(row.id) for name, row in components.items()}


def test_multiple_paths_shortest_path_and_graph_unknown() -> None:
    edges = (("root", "a"), ("root", "b"), ("a", "target"), ("b", "target"))
    traces = make_graph(edges)
    assert traces["a"].relationship == "direct"
    target = traces["target"]
    assert (target.relationship, target.depth, target.path_count) == ("transitive", 2, 2)
    assert [node.name for node in target.shortest_path] == ["root", "a", "target"]
    assert traces["independent"].relationship == "unknown"
    incomplete = make_graph(edges, complete=False)
    assert incomplete["a"].relationship == "direct"
    assert incomplete["target"].depth is None and incomplete["target"].observed_depth == 2
    assert incomplete["target"].path_count is None
    rootless = make_graph(edges, root=False)
    assert all(not trace.shortest_path and trace.depth is None for trace in rootless.values())


def test_cycle_makes_only_related_path_count_unknown() -> None:
    traces = make_graph((
        ("root", "a"), ("a", "b"), ("b", "a"), ("b", "target"), ("root", "independent"),
    ))
    target = traces["target"]
    assert target.cyclic_path_region and target.path_count is None and target.depth == 3
    assert traces["independent"].path_count == 1


async def create_and_upload(api: httpx.AsyncClient, name: str, document: dict | None = None) -> str:
    response = await api.post(f"{API}/applications", json={
        **APP, "name": name, "criticality": "critical", "internet_exposed": True,
    })
    assert response.status_code == 201, response.text
    app_id = response.json()["id"]
    return await upload(api, app_id, document)


async def upload(api: httpx.AsyncClient, app_id: str, document: dict | None = None) -> str:
    path = FIXTURES / "order-worker.cdx.json"
    content = json.dumps(document).encode() if document is not None else path.read_bytes()
    response = await api.post(f"{API}/scans/upload/{app_id}", files={"file": (path.name, content)})
    assert response.status_code == 201, response.text
    return response.json()["scan_id"]


def transitive_fixture() -> dict:
    document = json.loads((FIXTURES / "order-worker.cdx.json").read_bytes())
    document["dependencies"][0]["dependsOn"] = ["tslib"]
    document["dependencies"][-1]["dependsOn"] = ["lodash"]
    return document


@pytest.mark.asyncio
async def test_prioritize_api_sort_shared_impact_and_history(api: httpx.AsyncClient, feeds: Feeds, monkeypatch) -> None:
    delegate = feeds.handle
    feeds.advisory_ids = (PRIMARY, SECONDARY)

    def mixed(request: httpx.Request):
        if request.url.path.endswith("/" + SECONDARY):
            return httpx.Response(200, json=advisory(SECONDARY, cve=False, severity=False))
        return delegate(request)

    monkeypatch.setattr(feeds, "handle", mixed)
    local = await create_and_upload(api, "Direct worker")
    other = await create_and_upload(api, "Transitive worker", transitive_fixture())
    scan = f"{API}/scans/{local}"
    assert (await analyze(api, scan))["findings_detected"] == 2
    before = (await api.get(scan + "/risk-summary")).json()
    assert before["total_findings"] == 2 and before["assessed_findings"] == 0
    response = await api.post(scan + "/prioritize")
    assert response.status_code == 200, response.text
    summary = response.json()
    assert summary["assessed_findings"] == 2
    assert summary["kev_findings"] == 1 and summary["affected_application_count"] == 2
    ranked = (await api.get(scan + "/prioritized-findings?limit=1")).json()
    assert ranked["total"] == 2
    top = ranked["items"][0]
    assert top["priority"] == "critical" and top["score"] >= POLICY.exposed_production_kev_floor
    assert top["cvss"]["score"] == 5.3 and top["epss"] == 0.1234
    assert top["impact"]["shared"] and top["impact"]["local"]["relationship"] == "direct"
    alternative = next(item for item in top["impact"]["applications"] if item["scan_id"] == other)
    assert alternative["path"]["relationship"] == "transitive"
    assert [node["name"] for node in alternative["path"]["shortest_path"]] == ["order-worker", "tslib", "lodash"]
    reverse = (await api.get(scan + "/prioritized-findings?direction=asc&limit=1")).json()["items"][0]
    assert reverse["score"] < top["score"]
    cvss = (await api.get(scan + "/prioritized-findings?sort=cvss&direction=asc")).json()["items"]
    assert cvss[0]["cvss"]["score"] == 5.3 and cvss[1]["cvss"] is None
    epss = (await api.get(scan + "/prioritized-findings?sort=epss")).json()["items"]
    assert epss[0]["epss"] == 0.1234 and epss[1]["epss"] is None
    assert {"cvss", "epss", "kev"} <= set(reverse["missing"])

    history_url = f"{API}/findings/{top['finding_id']}/risk-assessment"
    history = (await api.get(history_url)).json()
    detail = history["items"][0]
    assert detail["explanation"] == top["explanation"]
    assert detail["policy"]["version"] == POLICY.version
    by_key = {item["key"]: item for item in detail["factors"]}
    assert by_key["kev_floor"]["evidence_ids"] and by_key["cvss"]["evidence_ids"]
    assert by_key["dependency"]["value"] == 1
    assert (await api.post(scan + "/prioritize")).status_code == 200
    history = (await api.get(history_url)).json()
    assert history["total"] == 2
    assert history["current_assessment_id"] == history["items"][0]["id"]
    assert history["items"][1]["id"] == top["id"]
    assert history["items"][0]["score"] == history["items"][1]["score"]


@pytest.mark.asyncio
async def test_current_scores_expire_after_new_analysis_but_history_remains(
    api: httpx.AsyncClient, feeds: Feeds, monkeypatch,
) -> None:
    scan = await initialize_scan(api)
    assert (await analyze(api, scan))["vulnerabilities_detected"] == 1
    refreshed = await api.post(scan + "/prioritize")
    assert refreshed.status_code == 200, refreshed.text
    finding_id = refreshed.json()["highest_priority_findings"][0]["finding_id"]
    url = f"{API}/findings/{finding_id}/risk-assessment"
    await analyze(api, scan)
    assert (await api.get(scan + "/risk-summary")).json()["assessed_findings"] == 0
    assert (await api.get(url)).json()["current_assessment_id"] is None

    feeds.advisory_ids = ()
    monkeypatch.setattr(analysis, "CACHE", http.ResponseCache())
    await analyze(api, scan)
    assert (await api.get(scan + "/findings")).json()["total"] == 0
    history = await api.get(url)
    assert history.status_code == 200 and history.json()["total"] == 1


@pytest.mark.asyncio
async def test_latest_peer_inventory_and_policy_version_history(api: httpx.AsyncClient, feeds: Feeds, inventory_db: Session):
    local = await create_and_upload(api, "Selected worker")
    peer = await api.post(f"{API}/applications", json={**APP, "name": "Peer worker"})
    peer_id = peer.json()["id"]
    first = await upload(api, peer_id)
    clean = json.loads((FIXTURES / "order-worker.cdx.json").read_bytes())
    clean["components"][0].update(version="4.17.21", purl="pkg:npm/lodash@4.17.21")
    second = await upload(api, peer_id, clean)
    # Control chronological order independently of database clock resolution.
    for index, peer_scan in enumerate((first, second)):
        inventory_db.get(Scan, UUID(peer_scan)).created_at = datetime.now(UTC) + timedelta(seconds=index)
    inventory_db.commit()
    target = f"{API}/scans/{local}"
    await analyze(api, target)
    risk = await api.post(target + "/prioritize")
    assert risk.json()["affected_application_count"] == 1

    with Session(inventory_db.get_bind()) as db, db.begin():
        scan = db.get(Scan, UUID(local))
        prioritize(db, scan, replace(POLICY, version="cg-risk-test-revision", kev_floor=70))
        rows = list(db.scalars(select(RiskAssessment).order_by(RiskAssessment.scored_at)))
        assert [row.policy_version for row in rows] == [POLICY.version, "cg-risk-test-revision"]
    finding_id = risk.json()["highest_priority_findings"][0]["finding_id"]
    history = (await api.get(f"{API}/findings/{finding_id}/risk-assessment")).json()
    assert [item["policy"]["kev_floor"] for item in history["items"]] == [70, 65]


def test_frozen_evaluation_is_reproducible_and_descriptive() -> None:
    first = compare(replay()[0])
    second = compare(replay()[0])
    assert first == second
    assert first["assessment_count"] == 8
    assert first["cvss_available"] == 8
    assert "No outcome labels" in first["interpretation"]
    assert {row["environment"] for row in first["rankings"]["cyberguard"][:4]} == {"production"}


@pytest.mark.skipif(os.environ.get("TEST_POSTGRES") != "1", reason="Requires configured PostgreSQL")
@pytest.mark.asyncio
async def test_postgres_risk_migration_and_ordering(feeds: Feeds, monkeypatch: pytest.MonkeyPatch):
    url = get_settings().database_url
    admin = create_engine(url)
    namespace = f"cg_risk_test_{uuid4().hex}"
    with admin.begin() as connection:
        connection.execute(text(f"CREATE SCHEMA {namespace}"))
    engine = create_engine(url, connect_args={"options": f"-c search_path={namespace}"})
    monkeypatch.setattr(session, "get_engine", lambda: engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    def request_session():
        with factory() as db:
            yield db

    config = Config(str(BACKEND / "alembic.ini"))
    try:
        command.upgrade(config, "head")
        command.check(config)
        app.dependency_overrides[session.get_session] = request_session
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000") as client:
            scan = await initialize_scan(client)
            await analyze(client, scan)
            assert (await client.post(scan + "/prioritize")).status_code == 200
            rows = (await client.get(scan + "/prioritized-findings?sort=cvss")).json()["items"]
            assert rows[0]["cvss"]["score"] == 5.3
        command.downgrade(config, "0003_vulnerability_intelligence")
    finally:
        app.dependency_overrides.pop(session.get_session, None)
        engine.dispose()
        with admin.begin() as connection:
            connection.execute(text(f"DROP SCHEMA {namespace} CASCADE"))
        admin.dispose()

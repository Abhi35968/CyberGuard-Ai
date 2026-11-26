import asyncio
from datetime import UTC, datetime, timedelta
import json
import os
from uuid import UUID, uuid4

import httpx
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.db import session
from app.main import app
from app.models.comparison import SbomComparison
from app.models.inventory import Component
from app.services import comparison
from app.services.comparison_inventory import compatibility, npm_satisfies
from app.services.intelligence.enrichment import EPSS_API
from app.services.monitoring import run_once
from test_inventory import API, BACKEND, FIXTURES, create_application, inventory_db, upload
from test_investigation import investigate
from test_package_ecosystems import PYPI_ID, record
from test_vulnerabilities import OSV_API, PRIMARY, Feeds, advisory, analyze, api, feeds, page

REMAINING = "TEST-LODASH-STILL-AFFECTED"
REMOVED = "TEST-TSLIB-REMOVED"
INTRODUCED = "TEST-BABEL-INTRODUCED"
ORIGINAL = "mixed-web-worker.cdx.json"
REPLACEMENT = "mixed-web-worker-replacement.cdx.json"


class ComparisonFeeds:
    def __init__(self, feeds: Feeds, monkeypatch: pytest.MonkeyPatch):
        self.delegate = feeds.handle
        self.mode = "normal"
        monkeypatch.setattr(feeds, "handle", self.respond)

    def respond(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url).split("?")[0]
        if url == f"{OSV_API}/querybatch":
            if self.mode == "timeout":
                raise httpx.ReadTimeout("Mock OSV timeout", request=request)
            results = []
            records = {
                ("npm", "lodash", "4.17.20"): (PRIMARY, REMAINING),
                ("npm", "lodash", "4.17.21"): (REMAINING,),
                ("npm", "tslib", "2.8.1"): (REMOVED,),
                ("PyPI", "jinja2", "3.1.4"): (PYPI_ID,),
                ("npm", "@babel/core", "7.24.0"): (INTRODUCED,),
            }
            for query in json.loads(request.content)["queries"]:
                ids = records.get((query["package"]["ecosystem"], query["package"]["name"], query["version"]), ())
                if self.mode == "unchanged_alert_missing":
                    ids = tuple(item for item in ids if item != PRIMARY)
                results.append(page(vulnerable=bool(ids), advisory_ids=ids))
            return httpx.Response(200, json={"results": results})
        if url == EPSS_API and self.mode == "epss":
            return httpx.Response(503)
        if url.startswith(f"{OSV_API}/vulns/"):
            advisory_id = url.rsplit("/", 1)[-1]
            if advisory_id == PYPI_ID:
                return httpx.Response(200, json=record(PYPI_ID))
            if advisory_id == PRIMARY:
                if self.mode == "disappeared":
                    return httpx.Response(404)
                item = advisory()
                if self.mode == "changed":
                    item["affected"][0]["ranges"][0]["events"][-1]["fixed"] = "4.18.0"
                return httpx.Response(200, json=item)
            if advisory_id == REMAINING:
                item = advisory(advisory_id)
                item["affected"][0]["ranges"][0]["events"][-1]["fixed"] = "4.17.22"
                return httpx.Response(200, json=item)
            name = {REMOVED: "tslib", INTRODUCED: "@babel/core"}[advisory_id]
            item = advisory(advisory_id, cve=False)
            item["affected"] = [{"package": {"ecosystem": "npm", "name": name},
                                 "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]
            return httpx.Response(200, json=item)
        return self.delegate(request)


async def store(api, application, filename, content=None):
    response = await upload(api, application, content or (FIXTURES / filename).read_bytes(), filename)
    assert response.status_code == 201, response.text
    return response.json()["scan_id"]


async def pair(api, *, filename=REPLACEMENT, content=None, prioritize=True):
    application = await create_application(api)
    original = await store(api, application, ORIGINAL)
    replacement = await store(api, application, filename, content)
    original_url = f"{API}/scans/{original}"
    assert (await analyze(api, original_url))["status"] == "completed"
    if prioritize:
        assert (await api.post(original_url + "/prioritize")).status_code == 200
    return application, {"original_scan_id": original, "replacement_scan_id": replacement}


async def start(api, application, payload):
    request = await api.post(f"{API}/applications/{application}/comparisons", json=payload)
    assert request.status_code == 202, request.text
    path = f"{API}/comparisons/{request.json()['id']}"
    return path, (await api.get(path)).json()


@pytest.mark.asyncio
async def test_complete_mixed_comparison_preserves_other_workflows(api, inventory_db, feeds, monkeypatch):
    ComparisonFeeds(feeds, monkeypatch)
    monkeypatch.setattr(get_settings(), "investigation_llm_provider", "disabled")
    application, payload = await pair(api)
    original = f"{API}/scans/{payload['original_scan_id']}"
    prior = (await api.get(original + "/findings")).json()
    finding = next(item for item in prior["items"] if item["vulnerability_id"] == PRIMARY)
    prior_risk = (await api.get(original + "/prioritized-findings")).json()
    investigation_path, _ = await investigate(api, finding["id"])
    approved = await api.post(investigation_path + "/review", json={"decision": "approve", "reviewer": "Engineer"})
    assert approved.status_code == 200
    monitoring = f"{API}/applications/{application}/monitoring"
    assert (await api.put(monitoring, json={"enabled": True})).status_code == 200
    assert run_once(sessionmaker(inventory_db.get_bind(), expire_on_commit=False), UUID(application))
    monitoring_before = (await api.get(monitoring + "/runs")).json()

    path, result = await start(api, application, payload)
    assert result["status"] == "completed", result
    assert result["policy_version"] == "cg-risk-1.0"
    summary = result["summary"]
    assert summary["components"] == {"upgraded": 2, "unchanged": 1, "added": 1, "removed": 1}
    assert summary["findings"] == {"cleared": 3, "remaining": 1, "introduced": 1}
    assert summary["original_risk"]["findings"] == 4 and summary["replacement_risk"]["findings"] == 2
    assert summary["risk_comparable"] and summary["graph_complete"]
    findings = {item["advisory_id"]: item for item in (await api.get(path + "/verification")).json()["items"]}
    for key, boundary in ((PRIMARY, "4.17.21"), (PYPI_ID, "3.1.5")):
        row = findings[key]
        assert row["outcome"] == "VERIFIED_CLEARED" and row["fixed_boundary"] == boundary
        assert row["replacement"]["affected_status"] == "not_affected"
        assert row["compatibility"]["build_test_status"] == "NOT_RUN"
        assert row["compatibility"]["status"] == "DECLARED_CONSTRAINTS_SATISFIED"
        assert {source["source"] for source in row["evidence"]} >= {"osv", "osv_query"}
        assert all(source["retrieved_at"] for source in row["evidence"])
    assert findings[REMOVED]["outcome"] == "NOT_APPLICABLE"
    assert findings[REMAINING]["outcome"] == "FIX_AVAILABLE_NOT_APPLIED"
    assert findings[REMAINING]["replacement"]["path"]["relationship"] == "transitive"
    assert findings[REMAINING]["replacement"]["epss"] is not None
    assert findings[INTRODUCED]["classification"] == "introduced"
    assert findings[INTRODUCED]["replacement_component"]["name"] == "@babel/core"
    assert findings[INTRODUCED]["compatibility"]["status"] == "NO_METADATA"
    assert (await api.get(path + "/findings?classification=cleared&limit=1")).json()["total"] == 3
    edges = (await api.get(path + "/components?kind=dependency")).json()["items"]
    assert {row["change"] for row in edges} == {"added", "removed", "relationship_changed"}
    assert (await api.get(original + "/findings")).json() == prior
    assert (await api.get(original + "/prioritized-findings")).json() == prior_risk
    assert (await api.get(investigation_path)).json()["status"] == "approved"
    assert (await api.get(monitoring + "/runs")).json() == monitoring_before
    assert (await api.get(f"{API}/scans/{payload['replacement_scan_id']}/vulnerability-summary")).json()["status"] == "not_started"
    duplicate, _ = await start(api, application, payload)
    assert duplicate == path
    assert (await api.post(path + "/retry")).status_code == 409


@pytest.mark.parametrize(("mode", "expected", "reason"), [
    ("changed", "UNCERTAIN", "advisory_scope_changed"),
    ("disappeared", "FIX_VERSION_SATISFIED", "documented_boundary_satisfied"),
    ("timeout", "FIX_VERSION_SATISFIED", "documented_boundary_satisfied"),
    ("epss", "FIX_VERSION_SATISFIED", "documented_boundary_satisfied"),
])
@pytest.mark.asyncio
async def test_incomplete_sources_cannot_clear_and_retry_is_idempotent(api, feeds, monkeypatch, mode, expected, reason):
    feeds = ComparisonFeeds(feeds, monkeypatch)
    application, payload = await pair(api, prioritize=False)
    feeds.mode = mode
    path, current = await start(api, application, payload)
    assert current["status"] == "partial", current
    matches = (await api.get(path + "/findings?classification=uncertain")).json()["items"]
    item = next(row for row in matches if row["advisory_id"] == PRIMARY)
    assert item["outcome"] == expected and item["reason_code"] == reason
    if mode != "changed":
        assert not current["summary"]["findings"].get("cleared")
    feeds.mode = "normal"
    retry = (await api.post(path + "/retry")).json()
    retried = f"{API}/comparisons/{retry['id']}"
    assert retried != path and retry["retry_of"] == current["id"]
    assert (await api.get(retried)).json()["status"] == "completed"
    assert (await api.post(path + "/retry")).json()["id"] == retry["id"]
    assert (await api.get(f"{API}/applications/{application}/comparisons")).json()["total"] == 2


@pytest.mark.asyncio
async def test_unmatched_same_version_downgrade_and_unresolved_identity(api, feeds, monkeypatch):
    service = ComparisonFeeds(feeds, monkeypatch)
    document = json.loads((FIXTURES / ORIGINAL).read_bytes())
    document["components"][1].update(version="2.8.0", purl="pkg:npm/tslib@2.8.0")
    document["components"].append({"type": "library", "name": "unknown project"})
    application, body = await pair(api, content=json.dumps(document).encode(), prioritize=False)
    service.mode = "unchanged_alert_missing"
    path, result = await start(api, application, body)
    assert result["status"] == "partial"
    assert result["summary"]["components"]["downgraded"] == 1
    assert result["summary"]["components"]["uncertain"] == 1
    findings = (await api.get(path + "/findings")).json()["items"]
    subject = next(item for item in findings if item["advisory_id"] == PRIMARY)
    assert subject["outcome"] == "UNCERTAIN" and subject["reason_code"] == "unmatched_without_verified_upgrade"
    assert (await api.get(path + "/components?kind=dependency")).json()["total"] == 0


@pytest.mark.asyncio
async def test_reject_cross_application_and_same_scan(api, feeds, monkeypatch):
    ComparisonFeeds(feeds, monkeypatch)
    app_id, payload = await pair(api)
    other = await create_application(api)
    unrelated = await store(api, other, ORIGINAL)
    path = f"{API}/applications/{app_id}/comparisons"
    assert (await api.post(path, json={**payload, "replacement_scan_id": unrelated})).status_code == 404
    assert (await api.post(path, json={**payload, "replacement_scan_id": payload["original_scan_id"]})).status_code == 422
    assert (await api.post(path, json={"original_scan_id": payload["replacement_scan_id"],
                                      "replacement_scan_id": payload["original_scan_id"]})).status_code == 409
    assert (await api.get(f"{API}/comparisons/{uuid4()}")).status_code == 404


@pytest.mark.asyncio
async def test_expired_and_failed_attempts_retain_history(api, inventory_db, feeds, monkeypatch):
    ComparisonFeeds(feeds, monkeypatch)
    application, payload = await pair(api, prioritize=False)
    factory = sessionmaker(inventory_db.get_bind(), expire_on_commit=False)
    with factory.begin() as db:
        attempt = comparison.queue(db, UUID(application), UUID(payload["original_scan_id"]), UUID(payload["replacement_scan_id"]))
        attempt.created_at = datetime.now(UTC) - comparison.LEASE - timedelta(seconds=1)
        first = attempt.id
    route = f"{API}/comparisons/{first}"
    assert (await api.get(route)).json()["status"] == "failed"
    real_collect = comparison.collect

    def unavailable(*args, **kwargs):
        raise RuntimeError("Injected failure before the report transaction")

    monkeypatch.setattr(comparison, "collect", unavailable)
    failure = (await api.post(route + "/retry")).json()
    failure_path = f"{API}/comparisons/{failure['id']}"
    assert (await api.get(failure_path)).json()["status"] == "failed"
    assert (await api.get(failure_path + "/components")).json()["total"] == 0
    monkeypatch.setattr(comparison, "collect", real_collect)
    success = (await api.post(failure_path + "/retry")).json()
    assert (await api.get(f"{API}/comparisons/{success['id']}")).json()["status"] == "completed"


@pytest.mark.parametrize(("version", "range_text", "satisfies"), [
    ("4.17.21", ">=4.17.20 <5.0.0", True), ("4.17.21", "<4.17.21", False),
    ("0.2.3", "^0.2.0", True), ("0.3.0", "^0.2.0", False), ("1.3.0", "~1.2.3", False),
    ("1.2.3", "=1.2.3", True), ("1.0.0-rc.1", "1.0.0-rc.1", True),
])
def test_npm_declared_constraint_semantics(version, range_text, satisfies):
    assert npm_satisfies(version, range_text) is satisfies


@pytest.mark.parametrize(("ecosystem", "version", "constraint", "status"), [
    ("npm", "4.17.21", "<4.17.21", "INCOMPATIBLE"),
    ("npm", "4.17.21", "latest", "UNRESOLVED"),
    ("pypi", "1!2.0.post1", ">=1!2.0,<1!3", "DECLARED_CONSTRAINTS_SATISFIED"),
    ("pypi", "1!2.0rc1", ">=1!2.0,<1!3", "INCOMPATIBLE"),
])
def test_static_compatibility_never_asserts_test_success(ecosystem, version, constraint, status):
    component = Component(name="example", ecosystem=ecosystem, version=version, purl=f"pkg:{ecosystem}/example@{version}",
                          metadata_json={"declared_constraints": [constraint]})
    result = compatibility(component)
    assert result.status == status and result.build_test_status == "NOT_RUN"


@pytest.mark.skipif(os.environ.get("TEST_POSTGRES") != "1", reason="Requires configured PostgreSQL")
@pytest.mark.asyncio
async def test_postgres_concurrent_comparisons_and_migration(feeds, monkeypatch):
    url = get_settings().database_url
    admin = create_engine(url)
    namespace = f"cg_comparison_{uuid4().hex}"
    with admin.begin() as conn:
        conn.execute(text(f"CREATE SCHEMA {namespace}"))
    engine = create_engine(url, connect_args={"options": f"-c search_path={namespace}"})
    factory = sessionmaker(engine, expire_on_commit=False)
    monkeypatch.setattr(session, "get_engine", lambda: engine)
    config = Config(str(BACKEND / "alembic.ini"))

    def get_session():
        with factory() as db:
            yield db

    try:
        command.upgrade(config, "head")
        command.check(config)
        app.dependency_overrides[session.get_session] = get_session
        ComparisonFeeds(feeds, monkeypatch)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000") as client:
            application, payload = await pair(client)
            endpoint = f"{API}/applications/{application}/comparisons"
            responses = await asyncio.gather(*(client.post(endpoint, json=payload) for _ in range(3)))
            assert all(item.status_code == 202 for item in responses)
            assert len({item.json()["id"] for item in responses}) == 1
            assert (await client.get(endpoint)).json()["items"][0]["status"] == "completed"
            with factory() as db:
                assert len(list(db.scalars(select(SbomComparison)))) == 1
        command.downgrade(config, "0007_continuous_monitoring")
        with engine.connect() as conn:
            names = set(inspect(conn).get_table_names(schema=namespace))
            assert "monitoring_runs" in names and "sbom_comparisons" not in names
        command.upgrade(config, "head")
        command.check(config)
    finally:
        app.dependency_overrides.pop(session.get_session, None)
        engine.dispose()
        with admin.begin() as conn:
            conn.execute(text(f"DROP SCHEMA {namespace} CASCADE"))
        admin.dispose()

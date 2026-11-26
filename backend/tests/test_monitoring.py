from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
import json
import os
from uuid import UUID, uuid4

import httpx
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, func, inspect, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.db import session
from app.main import app
from app.models.monitoring import MonitoringAlert, MonitoringObservation, MonitoringRun
from app.models.vulnerabilities import Finding
from app.services.intelligence.analysis import AnalysisResult
from app.services.intelligence.enrichment import EPSS_API, KEV_API, KEV_MIRROR, NVD_API
from app.services.monitoring import LEASE, claim, finalize, run_once
from app.services import monitoring
from test_inventory import API, BACKEND, FIXTURES, create_application, inventory_db, upload
from test_package_ecosystems import PYPI_ID, record
from test_vulnerabilities import CVE, OSV_API, PRIMARY, Feeds, advisory, api, feeds, page


class MonitoringFeeds:
    def __init__(self, feeds: Feeds, monkeypatch: pytest.MonkeyPatch):
        self.upstream = feeds.handle
        self.npm = True
        self.pypi = False
        self.kev = False
        self.fix = False
        self.cvss = 5.3
        self.epss = "0.1234"
        self.fail: str | None = None
        self.batches = []
        monkeypatch.setattr(feeds, "handle", self.respond)

    def respond(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url).split("?")[0]
        if url == f"{OSV_API}/querybatch":
            if self.fail == "osv":
                raise httpx.ReadTimeout("Test timeout", request=request)
            queries = json.loads(request.content)["queries"]
            self.batches.append(queries)
            return httpx.Response(200, json={"results": [
                page(vulnerable=self.npm, advisory_ids=(PRIMARY,))
                if query["package"] == {"ecosystem": "npm", "name": "lodash"}
                else page(vulnerable=self.pypi, advisory_ids=(PYPI_ID,))
                if query["package"] == {"ecosystem": "PyPI", "name": "jinja2"}
                else {} for query in queries
            ]})
        if url == f"{OSV_API}/vulns/{PRIMARY}":
            result = advisory()
            if not self.fix:
                result["affected"][0]["ranges"][0]["events"].pop()
            if self.cvss >= 7:
                result["database_specific"]["severity"] = "HIGH"
            return httpx.Response(200, json=result)
        if url == f"{OSV_API}/vulns/{PYPI_ID}":
            return httpx.Response(200, json=record(PYPI_ID))
        if url in {KEV_API, KEV_MIRROR}:
            if self.fail == "kev":
                return httpx.Response(503)
            document = self.upstream(request).json()
            document["vulnerabilities"][0]["cveID"] = CVE if self.kev else "CVE-2000-1234"
            return httpx.Response(200, json=document)
        if url == NVD_API:
            if self.fail == "nvd":
                return httpx.Response(503)
            document = self.upstream(request).json()
            metric = document["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"]
            metric["baseScore"] = self.cvss
            metric["baseSeverity"] = "HIGH" if self.cvss >= 7 else "MEDIUM"
            return httpx.Response(200, json=document)
        if url == EPSS_API:
            if self.fail == "epss":
                return httpx.Response(503)
            document = self.upstream(request).json()
            document["data"][0]["epss"] = self.epss
            return httpx.Response(200, json=document)
        return self.upstream(request)


def factory_for(db: Session):
    return sessionmaker(db.get_bind(), expire_on_commit=False)


async def prepare(api: httpx.AsyncClient, filename: str = "mixed-web-worker.cdx.json") -> tuple[UUID, str, str]:
    application = await create_application(api)
    stored = await upload(api, application, (FIXTURES / filename).read_bytes(), filename)
    assert stored.status_code == 201, stored.text
    root = f"{API}/applications/{application}/monitoring"
    enabled = await api.put(root, json={"enabled": True})
    assert enabled.status_code == 200, enabled.text
    return UUID(application), root, stored.json()["scan_id"]


async def process(api: httpx.AsyncClient, factory, app_id: UUID, root: str) -> dict:
    response = await api.post(root + "/run")
    assert response.status_code == 202, response.text
    run_id = response.json()["id"]
    job = run_once(factory, app_id)
    assert job is not None and str(job.id) == run_id
    result = await api.get(f"{API}/monitoring/runs/{run_id}")
    assert result.status_code == 200, result.text
    return result.json()


@pytest.mark.asyncio
async def test_configuration_and_pending_run(api: httpx.AsyncClient) -> None:
    app_id = await create_application(api)
    root = f"{API}/applications/{app_id}/monitoring"
    default = (await api.get(root)).json()
    assert not default["enabled"] and not default["eligible"] and default["next_at"] is None
    assert (await api.put(root, json={"enabled": True})).status_code == 409
    assert (await api.post(root + "/run")).status_code == 409
    assert (await api.put(root, json={"enabled": True, "interval_minutes": 14})).status_code == 422
    assert (await api.put(root, json={"enabled": True, "interval_minutes": 10081})).status_code == 422
    assert (await api.put(root, json={"enabled": True, "risk_threshold": 31})).status_code == 422
    assert (await api.get(f"{API}/applications/{uuid4()}/monitoring")).status_code == 404
    assert (await api.get(f"{API}/monitoring/runs/{uuid4()}")).status_code == 404
    assert (await api.post(f"{API}/monitoring/alerts/{uuid4()}/acknowledge")).status_code == 404
    stored = await upload(api, app_id, (FIXTURES / "order-worker.cdx.json").read_bytes())
    assert stored.status_code == 201
    updated = (await api.put(root, json={"enabled": True, "interval_minutes": 60, "risk_threshold": 12})).json()
    assert updated["enabled"] and updated["eligible"] and updated["interval_minutes"] == 60 and updated["next_at"]
    run = (await api.post(root + "/run")).json()
    assert run["status"] == "pending" and run["scan_id"] is None
    assert (await api.post(root + "/run")).json()["id"] == run["id"]
    stopped = (await api.put(root, json={"enabled": False, "interval_minutes": 60, "risk_threshold": 12})).json()
    assert not stopped["enabled"] and stopped["next_at"] is None and stopped["latest_status"] == "failed"


@pytest.mark.asyncio
async def test_monitoring_transitions_and_evidence(api, inventory_db, feeds, monkeypatch) -> None:
    live = MonitoringFeeds(feeds, monkeypatch)
    app_id, root, scan_id = await prepare(api)
    factory = factory_for(inventory_db)
    first = await process(api, factory, app_id, root)
    assert first["scan_id"] == scan_id and first["assessment_complete"]
    assert first["components_checked"] == 4 and first["successful_lookups"] == 7
    assert first["findings_observed"] == 1 and first["changes_detected"] == 0 and first["warnings"]

    live.pypi = live.kev = live.fix = True
    live.cvss = 8.8
    changed = await process(api, factory, app_id, root)
    assert changed["baseline_run_id"] == first["id"] and changed["changes_detected"] == 5
    observations = (await api.get(f"{API}/monitoring/runs/{changed['id']}/observations")).json()["items"]
    assert {row["observation"]["ecosystem"] for row in observations} == {"npm", "PyPI"}
    alerts = (await api.get(root + "/alerts")).json()["items"]
    by_kind = {alert["event_type"]: alert for alert in alerts}
    assert set(by_kind) == {"NEW_VULNERABILITY", "KEV_ADDED", "FIX_AVAILABLE", "SEVERITY_CHANGED", "RISK_CHANGED"}
    assert by_kind["NEW_VULNERABILITY"]["ecosystem"] == "pypi"
    assert by_kind["FIX_AVAILABLE"]["previous_value"] == [] and by_kind["FIX_AVAILABLE"]["current_value"] == ["4.17.21"]
    assert by_kind["SEVERITY_CHANGED"]["previous_value"]["cvss"] == 5.3
    assert by_kind["SEVERITY_CHANGED"]["current_value"]["cvss"] == 8.8
    assert by_kind["RISK_CHANGED"]["current_value"]["policy"] == "cg-risk-1.0"
    assert by_kind["RISK_CHANGED"]["previous_value"]["score"] == 47.6
    assert by_kind["RISK_CHANGED"]["current_value"]["score"] == 80
    assert {source["source"] for source in by_kind["KEV_ADDED"]["evidence"]} >= {"osv", "osv_query", "kev"}
    assert all(alert["evidence"] for alert in alerts)
    action = f"{API}/monitoring/alerts/{alerts[0]['id']}/acknowledge"
    acknowledged = (await api.post(action)).json()["acknowledged_at"]
    assert acknowledged and (await api.post(action)).json()["acknowledged_at"] == acknowledged
    assert any(alert["acknowledged_at"] == acknowledged for alert in (await api.get(root + "/alerts")).json()["items"])
    with factory() as db:
        assert db.scalar(select(func.count()).select_from(Finding)) == 0

    live.epss = "0.1235"
    repeated = await process(api, factory, app_id, root)
    assert repeated["changes_detected"] == 0 and (await api.get(root + "/alerts")).json()["total"] == 5
    live.npm = False
    removed = await process(api, factory, app_id, root)
    assert removed["changes_detected"] == 1
    event = next(item for item in (await api.get(root + "/alerts")).json()["items"]
                 if item["event_type"] == "ADVISORY_NO_LONGER_MATCHED")
    assert event["current_value"] == {"match": "not_matched"}
    assert "remediation is unverified" in event["explanation"]
    assert len([item for item in event["evidence"] if item["source"] == "osv_query"]) == 2
    live.npm = True
    assert (await process(api, factory, app_id, root))["changes_detected"] == 1


@pytest.mark.parametrize("source", ["osv", "nvd", "kev", "epss"])
@pytest.mark.asyncio
async def test_source_failure_preserves_successful_baseline(api, inventory_db, feeds, monkeypatch, source) -> None:
    live = MonitoringFeeds(feeds, monkeypatch)
    app_id, root, _ = await prepare(api)
    factory = factory_for(inventory_db)
    baseline = await process(api, factory, app_id, root)
    before = (await api.get(root)).json()["last_successful_at"]
    live.fail = source
    interrupted = await process(api, factory, app_id, root)
    assert interrupted["status"] == ("failed" if source == "osv" else "partial")
    assert source in interrupted["source_failures"] and not interrupted["assessment_complete"]
    assert interrupted["changes_detected"] == 0 and (await api.get(root)).json()["last_successful_at"] == before
    assert (await api.get(f"{API}/monitoring/runs/{baseline['id']}/observations")).json()["total"] == 1
    if source == "kev":
        observed = (await api.get(f"{API}/monitoring/runs/{interrupted['id']}/observations")).json()["items"][0]
        assert observed["observation"]["kev"] is None
    if source == "epss":
        observed = (await api.get(f"{API}/monitoring/runs/{interrupted['id']}/observations")).json()["items"][0]
        assert observed["observation"]["epss"] is None
    live.fail = None
    live.kev = True
    next_run = await process(api, factory, app_id, root)
    assert next_run["baseline_run_id"] == baseline["id"]
    assert "KEV_ADDED" in {item["event_type"] for item in (await api.get(root + "/alerts")).json()["items"]}


@pytest.mark.asyncio
async def test_restarts_pin_latest_scan_and_fence_stale_writes(api, inventory_db, feeds, monkeypatch) -> None:
    MonitoringFeeds(feeds, monkeypatch)
    app_id, root, old_scan = await prepare(api, "order-worker.cdx.json")
    factory = factory_for(inventory_db)
    assert run_once(factory, app_id)  # The opt-in was immediately due.
    request = await api.post(root + "/run")
    latest = await upload(api, str(app_id), (FIXTURES / "mixed-web-worker.cdx.json").read_bytes())
    assert latest.status_code == 201
    latest_scan = latest.json()["scan_id"]
    assert latest_scan != old_scan
    with factory() as db, db.begin():
        stale = claim(db, datetime.now(UTC) - LEASE - timedelta(seconds=1), app_id)
        assert stale is not None and str(stale.id) == request.json()["id"] and str(stale.scan_id) == latest_scan
    assert run_once(factory_for(inventory_db), app_id)
    history = (await api.get(root + "/runs")).json()["items"]
    assert [item["status"] for item in history] == ["completed", "failed", "completed"]
    assert history[0]["scan_id"] == latest_scan and history[0]["baseline_run_id"] is None
    empty = AnalysisResult({}, {}, {}, {}, {}, {})
    with factory() as db, db.begin():
        assert finalize(db, stale, empty, datetime.now(UTC)) is None


@pytest.mark.asyncio
async def test_transaction_failure_rolls_back_alerts_and_observations(api, inventory_db, feeds, monkeypatch) -> None:
    live = MonitoringFeeds(feeds, monkeypatch)
    app_id, root, _ = await prepare(api)
    factory = factory_for(inventory_db)
    baseline = await process(api, factory, app_id, root)
    live.pypi = True
    original = monitoring.detect_alerts

    def fail_after_pending_write(db, *args):
        db.add_all(original(db, *args))
        db.flush()
        raise RuntimeError("Injected transaction failure")

    monkeypatch.setattr(monitoring, "detect_alerts", fail_after_pending_write)
    failed = await process(api, factory, app_id, root)
    assert failed["status"] == "failed" and failed["baseline_run_id"] == baseline["id"]
    with factory() as db:
        assert db.scalar(select(func.count()).select_from(MonitoringAlert)) == 0
        assert db.scalar(select(func.count()).select_from(MonitoringObservation)) == 1
    monkeypatch.setattr(monitoring, "detect_alerts", original)
    repaired = await process(api, factory, app_id, root)
    assert repaired["changes_detected"] == 1 and repaired["baseline_run_id"] == baseline["id"]


@pytest.mark.skipif(os.environ.get("TEST_POSTGRES") != "1", reason="Requires configured PostgreSQL")
@pytest.mark.asyncio
async def test_postgres_workers_claim_once_and_monitor_mixed_scan(feeds, monkeypatch) -> None:
    now = datetime.now(UTC)
    url = get_settings().database_url
    admin = create_engine(url)
    namespace = f"cg_monitoring_{uuid4().hex}"
    with admin.begin() as conn:
        conn.execute(text(f"CREATE SCHEMA {namespace}"))
    engine = create_engine(url, connect_args={"options": f"-c search_path={namespace}"})
    factory = sessionmaker(engine, expire_on_commit=False)
    monkeypatch.setattr(session, "get_engine", lambda: engine)
    config = Config(str(BACKEND / "alembic.ini"))

    def request_session():
        with factory() as db:
            yield db

    def second_worker(application_id: UUID):
        with factory() as db, db.begin():
            return claim(db, now, application_id)

    try:
        command.upgrade(config, "head")
        command.check(config)
        app.dependency_overrides[session.get_session] = request_session
        live = MonitoringFeeds(feeds, monkeypatch)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000") as client:
            app_id, root, _ = await prepare(client)
            assert (await client.post(root + "/run")).status_code == 202
            with factory() as db, db.begin(), ThreadPoolExecutor(max_workers=1) as executor:
                job = claim(db, now, app_id)
                assert job is not None
                assert executor.submit(second_worker, app_id).result(timeout=5) is None
            with factory() as db, db.begin():
                db.get(MonitoringRun, job.id).lease_until = now - timedelta(seconds=1)
            assert run_once(factory, app_id)
            live.pypi = live.fix = True
            changed = await process(client, factory, app_id, root)
            assert changed["changes_detected"] == 2
            assert (await client.get(root + "/alerts")).json()["total"] == 2
        command.downgrade(config, "0006_package_identity")
        with engine.connect() as conn:
            tables = inspect(conn).get_table_names(schema=namespace)
            assert "components" in tables and "monitoring_runs" not in tables
        command.upgrade(config, "head")
        command.check(config)
    finally:
        app.dependency_overrides.pop(session.get_session, None)
        engine.dispose()
        with admin.begin() as conn:
            conn.execute(text(f"DROP SCHEMA {namespace} CASCADE"))
        admin.dispose()

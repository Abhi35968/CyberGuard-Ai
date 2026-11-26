import json
import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from alembic import command
from alembic.config import Config
from pydantic import SecretStr
from semver import Version
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.db import session
from app.main import app
from app.models.vulnerabilities import Evidence, Finding, Vulnerability, VulnerabilityAlias, VulnerabilityAnalysis
from app.services.intelligence import analysis, http
from app.services.intelligence.enrichment import EPSS_API, KEV_API, NVD_API
from app.services.intelligence.osv import AffectedRange, OSV, OSV_API, PackageKey, intervals
from test_inventory import API, APP, BACKEND, FIXTURES, inventory_db

PRIMARY = "GHSA-29mw-wpgm-hmr9"
SECONDARY = "TEST-NPM-ADVISORY"
CVE = "CVE-2020-28500"
VERSION = "4.17.20"
FIXED = "4.17.21"
MODIFIED = "2025-09-29T21:12:31.102523Z"


def advisory(advisory_id: str = PRIMARY, *, cve: bool = True, severity: bool = True) -> dict:
    return {
        "id": advisory_id, "modified": MODIFIED, "published": "2021-02-15T00:00:00Z",
        "summary": "Test advisory response",
        "aliases": [CVE, PRIMARY] if cve else [],
        "affected": [{
            "package": {"name": "lodash", "ecosystem": "npm"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "4.0.0"}, {"fixed": FIXED}]}],
        }],
        "database_specific": {"severity": "MODERATE"} if severity else {},
        "references": [{"type": "ADVISORY", "url": "https://osv.dev/vulnerability/" + PRIMARY}],
    }


def page(*, vulnerable: bool, advisory_ids: tuple[str, ...]) -> dict:
    if not vulnerable:
        return {}
    return {"vulns": [{"id": item, "modified": MODIFIED} for item in advisory_ids]}


class Feeds:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.calls: list[httpx.Request] = []
        self.advisory_ids = (PRIMARY,)
        self.include_cve = True
        self.include_severity = True
        self.fail: set[str] = set()
        self.rate_limits = 0
        self.fixed_as_match = False
        self.nvd_key: str | None = None
        monkeypatch.setattr(get_settings(), "nvd_api_key", None)
        monkeypatch.setattr(analysis, "CACHE", http.ResponseCache())
        monkeypatch.setattr(analysis, "create_http_client", self.client)
        monkeypatch.setattr(http, "sleep", lambda _: None)
        monkeypatch.setattr(http.SourceHTTP, "nvd_slot", lambda *_: None)

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handle))

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        url = str(request.url).split("?")[0]

        if url == f"{OSV_API}/querybatch":
            if "osv" in self.fail:
                raise httpx.ReadTimeout("Simulated timeout", request=request)
            if self.rate_limits:
                self.rate_limits -= 1
                return httpx.Response(429, headers={"Retry-After": "1"})
            queries = json.loads(request.content)["queries"]
            return httpx.Response(200, json={"results": [
                page(
                    vulnerable=query["package"] == {"name": "lodash", "ecosystem": "npm"}
                    and (query["version"] == VERSION or self.fixed_as_match),
                    advisory_ids=self.advisory_ids,
                )
                for query in queries
            ]})
        if url.startswith(f"{OSV_API}/vulns/"):
            return httpx.Response(200, json=advisory(
                url.rsplit("/", 1)[-1], cve=self.include_cve, severity=self.include_severity,
            ))
        if url == KEV_API:
            if "kev" in self.fail:
                return httpx.Response(503)
            return httpx.Response(200, json={
                "catalogVersion": "test", "dateReleased": "2026-11-25T00:00:00Z", "count": 1,
                "vulnerabilities": [{
                    "cveID": CVE, "dateAdded": "2026-11-22", "requiredAction": "Test-only entry",
                    "dueDate": "2026-12-10",
                }],
            })
        if url == EPSS_API:
            if "epss" in self.fail:
                return httpx.Response(503)
            assert request.url.params["cve"] == CVE
            return httpx.Response(200, json={
                "status": "OK", "total": 1, "offset": 0,
                "data": [{"cve": CVE, "epss": "0.1234", "percentile": "0.9123", "date": "2026-11-25"}],
            })
        if url == NVD_API:
            if "nvd" in self.fail:
                return httpx.Response(429, headers={"Retry-After": "60"})
            assert request.url.params["cveIds"] == CVE
            assert request.headers.get("apiKey") == self.nvd_key
            return httpx.Response(200, json={
                "totalResults": 1, "startIndex": 0,
                "vulnerabilities": [{"cve": {
                    "id": CVE, "published": "2021-02-15T00:00:00.000", "lastModified": "2025-09-29T00:00:00.000",
                    "weaknesses": [{
                        "source": "nvd@nist.gov", "type": "Primary",
                        "description": [{"lang": "en", "value": "CWE-1333"}],
                    }],
                    "references": [{"url": "https://nvd.nist.gov/vuln/detail/" + CVE}],
                    "metrics": {"cvssMetricV31": [{
                        "source": "nvd@nist.gov", "type": "Primary",
                        "cvssData": {"version": "3.1", "vectorString": "test", "baseScore": 5.3, "baseSeverity": "MEDIUM"},
                    }]},
                }}],
            })
        raise AssertionError(f"Unexpected request {request.method} {request.url}")


@pytest.fixture
def feeds(monkeypatch: pytest.MonkeyPatch) -> Feeds:
    return Feeds(monkeypatch)


@pytest_asyncio.fixture
async def api(inventory_db: Session) -> AsyncIterator[httpx.AsyncClient]:
    factory = sessionmaker(bind=inventory_db.get_bind(), expire_on_commit=False)

    def request_session():
        with factory() as db:
            yield db

    app.dependency_overrides[session.get_session] = request_session
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000") as client:
        yield client


async def initialize_scan(api: httpx.AsyncClient, *, components: list[dict] | None = None) -> str:
    application = await api.post(f"{API}/applications", json=APP)
    assert application.status_code == 201, application.text
    application_id = application.json()["id"]
    path = FIXTURES / "order-worker.cdx.json"
    data = path.read_bytes()
    if components is not None:
        sbom = json.loads(data)
        sbom["components"] = components
        sbom.pop("dependencies")
        data = json.dumps(sbom).encode()
    response = await api.post(f"{API}/scans/upload/{application_id}", files={"file": (path.name, data)})
    assert response.status_code == 201, response.text
    scan_id = response.json()["scan_id"]
    listed = await api.get(f"{API}/applications/{application_id}/scans")
    assert listed.json()["items"][0]["id"] == scan_id
    return f"{API}/scans/{scan_id}"


async def analyze(api: httpx.AsyncClient, scan: str) -> dict:
    response = await api.post(scan + "/analyze")
    assert response.status_code == 202, response.text
    assert response.json()["status"] == "running"
    result = await api.get(scan + "/vulnerability-summary")
    assert result.status_code == 200
    return result.json()


@pytest.mark.asyncio
async def test_detection_enrichment_and_idempotent_reanalysis(
    api: httpx.AsyncClient, feeds: Feeds, inventory_db: Session,
) -> None:
    scan = await initialize_scan(api)
    assert (await api.get(scan + "/vulnerability-summary")).json()["status"] == "not_started"
    first = await analyze(api, scan)
    assert first["status"] == "completed", first
    assert first["component_outcomes"] == {"vulnerability_found": 1, "no_vulnerability_found": 1}
    assert first["components_analyzed"] == 2
    assert first["vulnerabilities_detected"] == first["findings_detected"] == 1
    assert first["severity_counts"]["medium"] == first["kev_count"] == 1

    result = (await api.get(scan + "/findings?limit=1")).json()
    assert result["total"] == 1
    found = result["items"][0]
    assert (found["package_name"], found["package_version"], found["severity"]) == ("lodash", VERSION, "medium")
    assert found["identifiers"] == {"osv": [PRIMARY], "cve": [CVE], "ghsa": [PRIMARY], "other": []}
    assert found["kev"] is True and found["epss"] == pytest.approx(0.1234)
    detail = (await api.get(f"{API}/findings/{found['id']}")).json()
    assert detail["fixed_versions"] == [FIXED]
    sources = {row["source"]: row for row in detail["evidence"]}
    assert set(sources) == {"osv_query", "osv", "kev", "epss", "nvd"}
    assert all(row["retrieved_at"] and row["freshness"] == "fresh" for row in sources.values())
    assert sources["osv"]["payload"]["id"] == PRIMARY
    assert sources["osv_query"]["payload"]["version"] == VERSION
    assert sources["kev"]["payload"]["entry"]["dueDate"] == "2026-12-10"
    assert sources["epss"]["payload"]["percentile"] == pytest.approx(0.9123)
    assert sources["nvd"]["payload"]["cwes"] == ["CWE-1333"]

    vulnerability = (await api.get(f"{API}/vulnerabilities/{PRIMARY}")).json()
    assert vulnerability["aliases"]["cve"] == [CVE]
    assert vulnerability["source"]["retrieved_at"] == sources["osv"]["retrieved_at"]
    count = len(feeds.calls)
    assert (await analyze(api, scan))["vulnerabilities_detected"] == 1
    assert len(feeds.calls) == count
    assert (await api.get(scan + "/findings")).json()["items"][0]["id"] == found["id"]
    assert inventory_db.scalar(select(func.count()).select_from(Finding)) == 1
    assert inventory_db.scalar(select(func.count()).select_from(Vulnerability)) == 1
    assert inventory_db.scalar(select(func.count()).select_from(Evidence)) == 5


def component(ref: str, purl: str | None, version: str | None) -> dict:
    return {
        "type": "library", "bom-ref": ref, "name": ref,
        **({"purl": purl} if purl else {}),
        **({"version": version} if version else {}),
    }


@pytest.mark.asyncio
async def test_fixed_version_unsupported_ecosystem_and_missing_version(
    api: httpx.AsyncClient, feeds: Feeds,
) -> None:
    scan = await initialize_scan(api, components=[
        component("lodash", f"pkg:npm/lodash@{FIXED}", FIXED),
        component("wheel", "pkg:cargo/wheel@1.2.3", "1.2.3"),
        component("tslib", "pkg:npm/tslib", None),
        component("unknown", None, "1.0.0"),
    ])
    result = await analyze(api, scan)
    assert result["status"] == "completed"
    assert result["vulnerabilities_detected"] == 0
    assert result["components_analyzed"] == 1 and result["components_skipped"] == 3
    assert result["component_outcomes"] == {
        "no_vulnerability_found": 1, "unsupported_ecosystem": 1, "missing_version": 1, "missing_identity": 1,
    }
    assert len(feeds.calls) == 1
    assert json.loads(feeds.calls[0].content)["queries"] == [
        {"package": {"name": "lodash", "ecosystem": "npm"}, "version": FIXED}
    ]


@pytest.mark.asyncio
async def test_multiple_advisories_without_cve_or_severity(api: httpx.AsyncClient, feeds: Feeds) -> None:
    feeds.advisory_ids = (PRIMARY, SECONDARY)
    feeds.include_cve = feeds.include_severity = False
    scan = await initialize_scan(api)
    result = await analyze(api, scan)
    assert result["vulnerabilities_detected"] == 2
    assert result["severity_counts"]["unknown"] == 2
    assert result["enrichment_coverage"]["vulnerabilities_without_cve"] == 2
    assert result["kev_count"] is None
    assert len(feeds.calls) == 3
    assert all(item["severity"] is None and item["epss"] is None and item["kev"] is None
               for item in (await api.get(scan + "/findings")).json()["items"])


@pytest.mark.asyncio
async def test_shared_explicit_alias_and_optional_nvd_key(
    api: httpx.AsyncClient, feeds: Feeds, inventory_db: Session, monkeypatch: pytest.MonkeyPatch,
) -> None:
    feeds.advisory_ids = (PRIMARY, SECONDARY)
    feeds.nvd_key = "mock-key"
    monkeypatch.setattr(get_settings(), "nvd_api_key", SecretStr(feeds.nvd_key))
    scan = await initialize_scan(api)
    summary = await analyze(api, scan)
    assert summary["vulnerabilities_detected"] == 2
    assert summary["enrichment_coverage"]["cve_count"] == 1
    records = list(inventory_db.scalars(select(VulnerabilityAlias).where(
        VulnerabilityAlias.identifier == CVE
    )))
    assert {item.vulnerability_id for item in records} == {PRIMARY, SECONDARY}
    assert sum(str(call.url).startswith(NVD_API) for call in feeds.calls) == 1


@pytest.mark.asyncio
async def test_conflicting_osv_advisory_does_not_confirm_fixed_version(api: httpx.AsyncClient, feeds: Feeds) -> None:
    feeds.fixed_as_match = True
    scan = await initialize_scan(api, components=[component("lodash", f"pkg:npm/lodash@{FIXED}", FIXED)])
    result = await analyze(api, scan)
    assert result["status"] == "unavailable"
    assert result["vulnerabilities_detected"] is None
    assert (await api.get(scan + "/findings")).json()["total"] == 0
    assert "did not confirm" in " ".join(result["source_failures"]["osv"])


@pytest.mark.asyncio
async def test_partial_source_failures_and_osv_rate_limiting(api: httpx.AsyncClient, feeds: Feeds) -> None:
    feeds.rate_limits = 1
    feeds.fail.update({"epss", "nvd"})
    scan = await initialize_scan(api)
    result = await analyze(api, scan)
    assert result["status"] == "partial"
    assert result["vulnerabilities_detected"] == result["kev_count"] == 1
    assert set(result["source_failures"]) == {"epss", "nvd"}
    assert result["enrichment_coverage"]["available"] == {"kev": 1, "epss": 0, "nvd": 0}
    assert sum(str(call.url).endswith("/querybatch") for call in feeds.calls) == 2
    finding = (await api.get(scan + "/findings")).json()["items"][0]
    assert finding["epss"] is None and finding["kev"] is True


@pytest.mark.asyncio
async def test_osv_timeout_retains_previous_findings(api: httpx.AsyncClient, feeds: Feeds, monkeypatch) -> None:
    scan = await initialize_scan(api)
    assert (await analyze(api, scan))["status"] == "completed"
    feeds.fail.add("osv")
    monkeypatch.setattr(analysis, "CACHE", http.ResponseCache())
    result = await analyze(api, scan)
    assert result["status"] == "unavailable"
    assert result["vulnerabilities_detected"] is None
    assert result["component_outcomes"] == {"external_api_unavailable": 2}
    assert "Request timed out." in result["source_failures"]["osv"]
    finding = (await api.get(scan + "/findings")).json()["items"][0]
    assert finding["match_status"] == "previously_confirmed"
    assert sum(str(call.url).endswith("/querybatch") for call in feeds.calls) == 4


@pytest.mark.asyncio
async def test_invalid_and_interrupted_scan(api: httpx.AsyncClient, feeds: Feeds, inventory_db: Session) -> None:
    assert (await api.post(f"{API}/scans/{uuid4()}/analyze")).status_code == 404
    assert (await api.get(f"{API}/scans/{uuid4()}/vulnerability-summary")).status_code == 404
    scan = await initialize_scan(api)
    await analyze(api, scan)
    record = inventory_db.scalar(select(VulnerabilityAnalysis))
    record.status = "running"
    record.started_at = datetime.now(UTC) - timedelta(minutes=6)
    inventory_db.commit()
    assert (await api.get(scan + "/vulnerability-summary")).json()["status"] == "failed"
    assert (await analyze(api, scan))["status"] == "completed"


def test_osv_pagination_preserves_finished_queries() -> None:
    hits = page(vulnerable=True, advisory_ids=(PRIMARY,))
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.method == "GET":
            return httpx.Response(200, json=advisory())
        queries = json.loads(request.content)["queries"]
        if len(queries) == 2:
            return httpx.Response(200, json={"results": [hits, {"next_page_token": "next"}]})
        assert queries[0]["page_token"] == "next"
        return httpx.Response(200, json={"results": [{"next_page_token": "next"}]})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        transport = http.SourceHTTP(client)
        lodash, tslib = PackageKey("lodash", VERSION), PackageKey("tslib", "2.8.1")
        matches, incomplete = OSV(transport, http.ResponseCache()).lookup({lodash, tslib})
        assert len(matches[lodash]) == 1
        assert incomplete == {tslib}
        assert "OSV returned a repeated page token." in transport.failures["osv"]
        assert len(seen) == 3


def test_osv_numbered_ranges_follow_limit_and_last_affected_semantics() -> None:
    limited = AffectedRange(
        type="SEMVER", events=[{"introduced": "0"}, {"limit": "1.0.0"}, {"limit": "2.0.0"}],
    )
    assert intervals(limited, Version.parse("1.5.0"))[0][1] is None
    assert intervals(limited, Version.parse("2.0.0")) == []
    limited.events.append({"limit": "*"})
    assert intervals(limited, Version.parse("2.0.0"))[0][1] is None
    last = AffectedRange(type="SEMVER", events=[{"introduced": "0"}, {"last_affected": "1.0.0"}])
    assert intervals(last, Version.parse("1.0.0"))[0][1] is None
    assert intervals(last, Version.parse("1.0.1")) == []


@pytest.mark.skipif(os.environ.get("TEST_POSTGRES") != "1", reason="Requires configured PostgreSQL")
@pytest.mark.asyncio
async def test_postgres_detection_and_migration(feeds: Feeds, monkeypatch: pytest.MonkeyPatch) -> None:
    url = get_settings().database_url
    admin = create_engine(url)
    namespace = f"cg_intelligence_test_{uuid4().hex}"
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
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000") as api:
            scan = await initialize_scan(api)
            assert (await analyze(api, scan))["vulnerabilities_detected"] == 1
            assert (await analyze(api, scan))["vulnerabilities_detected"] == 1
        command.downgrade(config, "0002_inventory")
    finally:
        app.dependency_overrides.pop(session.get_session, None)
        engine.dispose()
        with admin.begin() as connection:
            connection.execute(text(f"DROP SCHEMA {namespace} CASCADE"))
        admin.dispose()

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import httpx
import pytest

from app.core.config import get_settings
from app.services.intelligence import analysis
from app.services.intelligence.http import ResponseCache, Snapshot, SourceError
from app.services.intelligence.osv import AffectedRange, OSVRecord, intervals, match_record
from app.services.package_identity import PackageKey, component_identity, identity_from_purl, parse_version
from test_inventory import API, APP, FIXTURES, inventory_db
from test_investigation import investigate
from test_vulnerabilities import MODIFIED, OSV_API, PRIMARY, Feeds, analyze, api, feeds, page

PYPI_ID = "GHSA-q2x7-8rv6-6q7h"
PYPI_SECOND = "TEST-PYPI-SECOND"


def test_identity_preserves_scoped_and_original_names() -> None:
    npm = identity_from_purl("pkg:npm/%40babel/core@7.24.0", "core", "7.24.0")
    assert (npm.namespace, npm.original_name, npm.key) == ("@babel", "core", PackageKey("@babel/core", "7.24.0"))
    python = identity_from_purl("pkg:pypi/Demo.._Package@1%212.0RC1", "Demo.._Package", "1!2.0rc1")
    assert python.original_name == "Demo.._Package"
    assert python.purl == "pkg:pypi/demo-package@1%212.0RC1"
    assert python.key == PackageKey("demo-package", "1!2.0RC1", "PyPI")


@pytest.mark.parametrize(("purl", "ecosystem", "version", "outcome"), [
    (None, None, "1.2.3", "missing_identity"),
    ("https://example.com/pkg", None, None, "missing_identity"),
    ("pkg:cargo/example@1.2.3", "cargo", "1.2.3", "unsupported_ecosystem"),
    ("pkg:pypi/example", "pypi", None, "missing_version"),
    ("pkg:pypi/example@1.2?repository_url=https%3A%2F%2Fexample.org", "pypi", "1.2", "unsupported_package_identity"),
    ("pkg:npm/example@1.2.3", "pypi", "1.2.3", "missing_identity"),
    ("pkg:pypi/example@1.2.3", "pypi", "2.0", "invalid_version"),
])
def test_unresolved_identities(purl: str | None, ecosystem: str | None, version: str | None, outcome: str) -> None:
    assert component_identity(SimpleNamespace(
        name="example", original_name=None, purl=purl, ecosystem=ecosystem, version=version,
    )) == (None, outcome)


@pytest.mark.parametrize(("ecosystem", "raw"), [
    ("npm", "1.2"), ("npm", "^1.2.3"), ("PyPI", ">=1.2"), ("PyPI", "1.2.*"), ("PyPI", "1!"),
])
def test_versions_require_exact_installed_value(ecosystem: str, raw: str) -> None:
    with pytest.raises(ValueError, match="exact"):
        parse_version(ecosystem, raw)


@pytest.mark.parametrize(("ecosystem", "events", "installed", "matched", "fix"), [
    ("npm", [{"introduced": "1.0.0-rc.1"}, {"fixed": "1.0.0"}], "1.0.0-rc.1", True, "1.0.0"),
    ("npm", [{"introduced": "1.0.0-rc.1"}, {"fixed": "1.0.0"}], "1.0.0", False, None),
    ("PyPI", [{"introduced": "0"}], "0.dev0", True, None),
    ("PyPI", [{"introduced": "1!2.0rc2"}, {"fixed": "1!2.0.post1"}], "1!2.0rc1", False, None),
    ("PyPI", [{"introduced": "1!2.0rc2"}, {"fixed": "1!2.0.post1"}], "1!2.0rc2", True, "1!2.0.post1"),
    ("PyPI", [{"introduced": "1!2.0rc2"}, {"fixed": "1!2.0.post1"}], "1!2.0.post1", False, None),
    ("PyPI", [{"introduced": "0"}, {"last_affected": "1.2.0"}], "1.2", True, None),
    ("PyPI", [{"introduced": "0"}, {"last_affected": "1.2"}], "1.2.post1", False, None),
    ("PyPI", [{"introduced": "0"}, {"limit": "2.0"}], "2.0rc1", True, None),
    ("PyPI", [{"introduced": "0"}, {"limit": "2.0"}], "2.0", False, None),
    ("PyPI", [{"last_affected": "2.0"}, {"introduced": "2.0.0"}], "2.0", True, None),
    ("PyPI", [{"last_affected": "2.0"}, {"introduced": "2.0.0"}], "2.0.post1", False, None),
])
def test_version_boundaries(ecosystem: str, events: list[dict], installed: str, matched: bool, fix: str | None) -> None:
    span = AffectedRange(type="SEMVER" if ecosystem == "npm" else "ECOSYSTEM", events=events)
    result = intervals(span, parse_version(ecosystem, installed))
    assert bool(result) is matched
    if result:
        assert result[0][1] == fix


def record(advisory: str, *, fix: str = "3.1.5") -> dict:
    return {
        "id": advisory, "modified": MODIFIED, "summary": "Mocked PyPI advisory",
        "affected": [{
            "package": {"name": "JINJA2", "ecosystem": "PyPI", "purl": "pkg:pypi/jinja2"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fix}]}],
        }],
    }


def test_osv_validates_ecosystem_and_multiple_ranges() -> None:
    raw = record(PYPI_ID)
    affected = raw["affected"][0]
    affected["versions"] = ["3.1.4.0"]
    affected["ranges"] += [
        {"type": "ECOSYSTEM", "events": [{"introduced": "3.0"}, {"fixed": "3.2.0"}]},
        {"type": "ECOSYSTEM", "events": [{"introduced": "4.0"}, {"fixed": "4.1"}]},
    ]
    now = datetime.now(UTC)
    snapshot = Snapshot.new(raw, timedelta(minutes=15), now)
    advisory = OSVRecord.model_validate(raw)
    match = match_record(PackageKey("jinja2", "3.1.4", "PyPI"), advisory, snapshot)
    assert match and match.fixed == ["3.1.5", "3.2.0"] and len(match.ranges) == 2
    with pytest.raises(SourceError):
        match_record(PackageKey("jinja2", "3.1.4"), advisory, snapshot)
    affected["ranges"] = []
    match = match_record(PackageKey("jinja2", "3.1.4", "PyPI"), OSVRecord.model_validate(raw), snapshot)
    assert match and match.ranges == [] and match.fixed == []
    affected["package"]["purl"] = "pkg:npm/jinja2"
    with pytest.raises(SourceError):
        match_record(PackageKey("jinja2", "3.1.4", "PyPI"), OSVRecord.model_validate(raw), snapshot)


@pytest.mark.asyncio
async def test_mixed_inventory_detection_risk_and_investigation(
    api: httpx.AsyncClient, feeds: Feeds, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(get_settings(), "investigation_llm_provider", "disabled")
    upstream = feeds.handle
    observed = []
    pypi_detail_failed = False

    def respond(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == f"{OSV_API}/querybatch":
            queries = json.loads(request.content)["queries"]
            observed.extend(queries)
            return httpx.Response(200, json={"results": [
                page(vulnerable=True, advisory_ids=(PYPI_ID, PYPI_SECOND))
                if item["package"] == {"name": "jinja2", "ecosystem": "PyPI"} and item["version"] == "3.1.4"
                else page(vulnerable=item["package"] == {"name": "lodash", "ecosystem": "npm"}, advisory_ids=(PRIMARY,))
                for item in queries
            ]})
        if url == f"{OSV_API}/vulns/{PYPI_ID}":
            if pypi_detail_failed:
                return httpx.Response(404)
            return httpx.Response(200, json=record(PYPI_ID))
        if url == f"{OSV_API}/vulns/{PYPI_SECOND}":
            return httpx.Response(200, json=record(PYPI_SECOND, fix="3.1.6"))
        return upstream(request)

    monkeypatch.setattr(feeds, "handle", respond)
    path = FIXTURES / "mixed-web-worker.cdx.json"
    application = (await api.post(f"{API}/applications", json=APP)).json()["id"]
    payload = {"file": (path.name, path.read_bytes())}
    upload = await api.post(f"{API}/scans/upload/{application}", files=payload)
    assert upload.status_code == 201, upload.text
    summary = upload.json()["summary"]
    assert summary["ecosystem_distribution"] == {"npm": 2, "pypi": 2}
    assert summary["transitive_dependency_count"] == 1
    scan = f"{API}/scans/{upload.json()['scan_id']}"
    inventory = (await api.get(scan + "/components?ecosystem=pypi")).json()
    jinja = next(item for item in inventory["items"] if item["name"] == "jinja2")
    assert inventory["total"] == 2 and jinja["original_name"] == "Jinja2"
    assert jinja["identity_status"] == "eligible"

    peer = (await api.post(f"{API}/applications", json={**APP, "name": "Peer"})).json()["id"]
    assert (await api.post(f"{API}/scans/upload/{peer}", files=payload)).status_code == 201
    by_advisory: dict[str, str] = {}
    for _ in range(2):
        result = await analyze(api, scan)
        assert (result["status"], result["findings_detected"], result["components_analyzed"]) == ("completed", 3, 4)
        assert result["component_outcomes"] == {"no_vulnerability_found": 2, "vulnerability_found": 2}
        current = {item["vulnerability_id"]: item["id"] for item in (await api.get(scan + "/findings")).json()["items"]}
        assert not by_advisory or current == by_advisory
        by_advisory = current
    assert {(item["package"]["ecosystem"], item["package"]["name"], item["version"]) for item in observed} == {
        ("npm", "lodash", "4.17.20"), ("npm", "tslib", "2.8.1"),
        ("PyPI", "jinja2", "3.1.4"), ("PyPI", "markupsafe", "3.0.2"),
    }
    assert len(observed) == 4
    findings = (await api.get(scan + "/findings?ecosystem=pypi&limit=1")).json()
    assert findings["total"] == 2 and len(findings["items"]) == 1
    assert (await api.get(scan + "/findings?ecosystem=npm")).json()["total"] == 1
    all_findings = (await api.get(scan + "/findings")).json()["items"]
    python = next(item for item in all_findings if item["vulnerability_id"] == PYPI_ID)
    detail = (await api.get(f"{API}/findings/{python['id']}")).json()
    assert detail["purl"] == "pkg:pypi/jinja2@3.1.4" and detail["fixed_versions"] == ["3.1.5"]
    query = next(item for item in detail["evidence"] if item["source"] == "osv_query")
    assert query["retrieved_at"] and query["payload"]["ecosystem"] == "PyPI"
    assert (await api.post(scan + "/prioritize")).status_code == 200
    ranked = (await api.get(scan + "/prioritized-findings")).json()
    assert ranked["total"] == 3
    py_rank = next(item for item in ranked["items"] if item["vulnerability_id"] == PYPI_ID)
    assert py_rank["policy_version"] == "cg-risk-1.0" and py_rank["impact"]["affected_application_count"] == 2
    for finding_id, ecosystem, installed, fixed in [
        (python["id"], "PyPI", "3.1.4", "3.1.5"),
        (next(item["id"] for item in all_findings if item["vulnerability_id"] == PRIMARY), "npm", "4.17.20", "4.17.21"),
    ]:
        _, investigation = await investigate(api, finding_id)
        assert investigation["status"] == "awaiting_review"
        report = investigation["report"]
        option = report["recommendations"][0]
        assert report["asset"]["package_ecosystem"] == ecosystem
        assert (option["package_ecosystem"], option["installed_version"], option["target_version"]) == (ecosystem, installed, fixed)
        assert option["advisory_id"] == report["intelligence"]["vulnerability_id"]
        assert option["verification"] == "advisory_fixed" and option["compatibility"] == "unverified"
        assert set(option["evidence_ids"]) <= {entry["id"] for entry in report["evidence"]}
        if ecosystem == "PyPI":
            assert option["related_advisories"] == [PYPI_SECOND]

    pypi_detail_failed = True
    monkeypatch.setattr(analysis, "CACHE", ResponseCache())
    result = await analyze(api, scan)
    assert result["status"] == "partial" and "osv" in result["source_failures"]
    updated = {item["vulnerability_id"]: item for item in (await api.get(scan + "/findings")).json()["items"]}
    assert updated[PYPI_ID]["id"] == by_advisory[PYPI_ID]
    assert updated[PYPI_ID]["match_status"] == "previously_confirmed"
    assert updated[PRIMARY]["match_status"] == "confirmed"

import json
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api import inventory
from app.core.config import get_settings
from app.models.inventory import Application
from app.services import sbom
from app.services.dependency_graph import SbomValidationError
from test_inventory import API, APP, FIXTURES, inventory_db
from test_investigation import investigate
from test_vulnerabilities import Feeds, analyze, api, feeds


@pytest.mark.asyncio
async def test_local_http_boundary_guards_browser_mutations(
    api: httpx.AsyncClient, inventory_db: Session,
) -> None:
    rejected_host = await api.get("/health", headers={"Host": "untrusted.example"})
    assert rejected_host.status_code == 400
    for headers in (
        {"Origin": "https://untrusted.example", "Sec-Fetch-Site": "cross-site"},
        {"Origin": "null"},
        {"Origin": "http://127.0.0.1:9000", "Sec-Fetch-Site": "same-site"},
        {"Sec-Fetch-Site": "cross-site"},
        {"Origin": "http://127.0.0.1:8000, https://untrusted.example"},
    ):
        response = await api.post(f"{API}/applications", json=APP, headers=headers)
        assert response.status_code == 403
        assert "access-control-allow-origin" not in response.headers

    review = await api.post(
        f"{API}/investigations/{uuid4()}/review",
        json={"decision": "approve", "reviewer": "Local test"},
        headers={"Origin": "https://untrusted.example"},
    )
    assert review.status_code == 403
    assert inventory_db.scalar(select(Application)) is None

    response = await api.post(f"{API}/applications", json=APP, headers={
        "Origin": "http://127.0.0.1:5173", "Host": "127.0.0.1:5173", "Sec-Fetch-Site": "same-origin",
    })
    assert response.status_code == 201
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"


@pytest.mark.asyncio
async def test_validation_error_discards_supplied_values(api: httpx.AsyncClient) -> None:
    marker = "sensitive-input-marker"
    response = await api.post(f"{API}/applications", json={**APP, "criticality": marker})
    assert response.status_code == 422
    assert marker not in response.text
    assert "criticality" in response.json()["detail"][0]["loc"]
    assert "input" not in response.json()["detail"][0]


@pytest.mark.asyncio
async def test_upload_removes_path_segments_and_budgets_request_body(
    api: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch,
) -> None:
    application = (await api.post(f"{API}/applications", json=APP)).json()
    url = f"{API}/scans/upload/{application['id']}"
    payload = (FIXTURES / "order-worker.cdx.json").read_bytes()
    result = await api.post(url, files={"file": ("../../elsewhere/inventory.json", payload)})
    assert result.status_code == 201, result.text
    scan = await api.get(f"{API}/scans/{result.json()['scan_id']}")
    assert scan.json()["original_filename"] == "inventory.json"

    monkeypatch.setattr(get_settings(), "sbom_max_upload_bytes", 64)
    rejected = await api.post(
        url, content=b"", headers={"Content-Type": "multipart/form-data; boundary=release", "Content-Length": "70000"},
    )
    assert rejected.status_code == 413

    class SlowForm:
        def __init__(self, *_args, **_kwargs) -> None:
            pass

        async def parse(self):
            raise TimeoutError()

    monkeypatch.setattr(inventory, "MultiPartParser", SlowForm)
    assert (await api.post(url, files={"file": ("slow.json", b"{}")})).status_code == 408


@pytest.mark.parametrize("oversize", ["components", "edges", "complexity"])
def test_large_json_preflight_runs_before_schema_validation(monkeypatch: pytest.MonkeyPatch, oversize: str) -> None:
    def should_not_run(_version):
        pytest.fail("CycloneDX validator should not process an oversized inventory")

    monkeypatch.setattr(sbom, "schema_validator", should_not_run)
    document = {"bomFormat": "CycloneDX", "specVersion": "1.6"}
    if oversize == "components":
        document["components"] = [{"type": "library", "name": "oversize"}] * 5001
        expected = "inventory components"
    elif oversize == "edges":
        document["dependencies"] = [{"ref": "root", "dependsOn": ["library"] * 20001}]
        expected = "dependency edges"
    else:
        monkeypatch.setattr(sbom, "MAX_JSON_VALUES", 10)
        document["extra"] = [0] * 20
        expected = "structural complexity"
    with pytest.raises(SbomValidationError, match=expected):
        sbom.parse_sbom(json.dumps(document).encode())


@pytest.mark.asyncio
async def test_investigation_without_risk_or_dependency_edges_keeps_unknown_fields(
    api: httpx.AsyncClient, feeds: Feeds, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(get_settings(), "investigation_llm_provider", "disabled")
    path = FIXTURES / "order-worker.cdx.json"
    document = json.loads(path.read_bytes())
    document.pop("dependencies")
    application = (await api.post(f"{API}/applications", json=APP)).json()
    response = await api.post(f"{API}/scans/upload/{application['id']}", files={
        "file": (path.name, json.dumps(document).encode()),
    })
    assert response.status_code == 201, response.text
    scan = f"{API}/scans/{response.json()['scan_id']}"
    assert (await analyze(api, scan))["findings_detected"] == 1
    finding = (await api.get(scan + "/findings")).json()["items"][0]
    model = (await api.get(scan + "/ml-summary")).json()
    assert model["model_available"] is False and model["items"][0]["deterministic_risk_score"] is None
    url, investigation = await investigate(api, finding["id"])
    report = investigation["report"]
    assert report["risk"] is None
    assert report["asset"]["impact"]["local"]["relationship"] == "unknown"
    assert report["llm"]["status"] == "unavailable"
    assert any("current deterministic risk assessment is unavailable" in warning for warning in report["warnings"])
    rejected = await api.post(url + "/review", json={"decision": "reject", "reviewer": "Release test"})
    assert rejected.status_code == 200 and rejected.json()["status"] == "rejected"

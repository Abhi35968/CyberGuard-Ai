from datetime import UTC, date, datetime
import gzip
import json
from pathlib import Path
from uuid import uuid4

import httpx
from pydantic import ValidationError
import pytest

from app.ml.artifact import LinearReplayArtifact, ReplayFeatures, load_linear_artifact
from app.ml.dataset import FEATURES, Receipt, Snapshot, prepare, read_snapshot
from app.ml.report import REPORT_PATH, load_model_info
from app.ml.sources import EPSS_VERSION
from test_inventory import API, inventory_db
from test_vulnerabilities import Feeds, analyze, api, feeds, initialize_scan

A, B, C, D, E = (f"CVE-2025-{index:04}" for index in (1001, 1002, 1003, 1004, 1005))


def snap(day: str, scores: dict[str, tuple[float | None, float | None]]) -> Snapshot:
    t = datetime.fromisoformat(day + "T14:00:00+00:00")
    return Snapshot(t.date(), t, scores)


def test_preparation_excludes_known_and_censored_kev_and_future_cvss() -> None:
    snapshots = [
        snap("2025-04-01", {E: (0.1, 0.5)}),
        snap("2025-05-01", {A: (0.10, 0.5), B: (0.2, 0.6), C: (None, 0.7), E: (0.1, 0.5)}),
        snap("2025-06-01", {A: (0.15, 0.5), B: (0.1, 0.4), C: (0.2, None), D: (0.5, 0.9)}),
        snap("2025-07-01", {A: (0.3, 0.5), D: (0.5, 0.9), E: (0.1, 0.5)}),
        snap("2025-08-01", {E: (0.1, 0.5)}),
    ]
    known = {A: date(2025, 7, 1), B: date(2025, 6, 1)}
    receipts = {
        A: Receipt(datetime(2025, 6, 2, tzinfo=UTC), "future", 9.8, "3.1"),
        C: Receipt(datetime(2025, 6, 1, 18, tzinfo=UTC), "before-cutoff", 7.0, "3.1"),
    }
    rows, excluded = prepare(snapshots, known, date(2025, 8, 30), receipts)
    assert [row.cve for row in rows] == [A, C]
    positive, negative = rows
    assert positive.label == 1 and positive.cvss is None and positive.nvd_received_at is None
    assert positive.epss_delta == pytest.approx(0.05)
    assert negative.label == 0 and negative.nvd_age_days == 0 and negative.cvss == 7
    assert negative.epss_previous is None and negative.epss_delta is None and negative.epss_percentile is None
    assert excluded["already_in_kev"] == 1 and excluded["censored"] == 1


def test_chronological_split_purges_train_label_overlap_and_keeps_one_observation() -> None:
    rows, _ = prepare(
        [
            snap("2025-04-01", {E: (0.1, 0.5)}),
            snap("2025-05-01", {A: (0.1, 0.5)}),
            snap("2025-06-01", {A: (0.1, 0.5), B: (0.2, 0.5)}),
            snap("2025-07-01", {B: (0.2, 0.5), C: (0.3, 0.5)}),
            snap("2025-08-01", {A: (0.1, 0.5), C: (0.3, 0.5)}),
        ],
        {}, date(2026, 4, 1), {}, test_start=date(2025, 8, 1), horizon=60,
    )
    assert [(row.cve, row.split) for row in rows] == [(A, "train"), (B, "embargo"), (C, "test")]
    assert rows[0].label_end < rows[-1].prediction_date


def test_epss_snapshot_normalizes_and_deduplicates(tmp_path: Path) -> None:
    path = tmp_path / "archive.csv.gz"

    def write(score: str) -> None:
        with gzip.open(path, "wt", encoding="utf-8") as handle:
            handle.write(f"#model_version:{EPSS_VERSION},score_date:2025-05-01T14:00:00Z\n")
            handle.write(f"cve,epss,percentile\n cve-2025-1001 ,0.1,\nCVE-2025-1001,{score},\n")

    write("0.1")
    data = read_snapshot(path, date(2025, 5, 1))
    assert data.values == {A: (0.1, None)} and data.duplicates == 1
    write("0.2")
    with pytest.raises(ValueError, match="Conflicting EPSS"):
        read_snapshot(path, date(2025, 5, 1))
    with pytest.raises(ValueError, match="Unexpected EPSS date"):
        read_snapshot(path, date(2025, 6, 1))


def test_historical_cvss_uses_base_metrics_only() -> None:
    pytest.importorskip("cvss")
    from app.ml.dataset import historic_cvss

    base = "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert historic_cvss([{"version": "CVSS V4.0", "value": base + "/E:U"}]) == historic_cvss([
        {"version": "CVSS V4.0", "value": base},
    ])
    v3 = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert historic_cvss([{"version": "CVSS V3.1", "value": v3}]) == (9.8, "3.1")


def test_model_loading_validation_imputation_and_out_of_scope(tmp_path: Path) -> None:
    artifact = LinearReplayArtifact(
        version="test-offline", purpose="offline_rank_replay", epss_version=EPSS_VERSION,
        first_validated_date="2026-02-01", last_validated_date="2026-05-01",
        features=list(FEATURES), medians=[0, 0, 0, 0, 5, 14], missing_indices=[4],
        mean=[0, 0, 0, 0, 0, 0, 0], scale=[1, 1, 1, 1, 1, 1, 1],
        coefficients=[0, 0, 0, 0, 0.1, 0, -0.5], intercept=0, max_training_age_days=60,
    )
    path = tmp_path / "model.json"
    path.write_text(artifact.model_dump_json(), encoding="utf-8")
    loaded = load_linear_artifact(path)
    values = ReplayFeatures(score_date="2026-02-01", epss_version=EPSS_VERSION, epss=0.2)
    assert loaded.ranking_score(values) == pytest.approx(0.5)
    with pytest.raises(ValueError, match="outside"):
        loaded.ranking_score(values.model_copy(update={"epss_version": "v2026.06.15"}))
    with pytest.raises(ValueError, match="training range"):
        loaded.ranking_score(values.model_copy(update={"nvd_age_days": 61}))
    with pytest.raises(ValidationError):
        ReplayFeatures(score_date="2026-02-01", epss_version=EPSS_VERSION, epss=1.1)
    with pytest.raises(ValidationError, match="does not match"):
        ReplayFeatures(score_date="2026-02-01", epss_version=EPSS_VERSION, epss=0.2, epss_previous=0.1, epss_delta=0)
    broken = artifact.model_dump(mode="json")
    broken["features"].reverse()
    path.write_text(json.dumps(broken), encoding="utf-8")
    with pytest.raises(ValidationError):
        load_linear_artifact(path)


def test_report_fails_closed_and_bundled_result_is_valid(tmp_path: Path) -> None:
    path = tmp_path / "missing.json"
    assert load_model_info(path).status == "unavailable"
    path.write_text('{"available": true}', encoding="utf-8")
    assert not load_model_info(path).available
    bundled = load_model_info(REPORT_PATH)
    assert bundled.status == "offline_evaluation"
    assert not bundled.available and bundled.partitions["test"].positive > 0
    assert "logistic_regression" in bundled.evaluation


@pytest.mark.asyncio
async def test_ml_endpoints_leave_deterministic_assessment_separate(api: httpx.AsyncClient, feeds: Feeds) -> None:
    metadata = await api.get(f"{API}/ml/model-info")
    assert metadata.status_code == 200
    report = metadata.json()
    assert report["available"] is False and report["status"] == "offline_evaluation"
    assert "epss_delta" in report["features"]
    scan = await initialize_scan(api)
    assert (await analyze(api, scan))["findings_detected"] == 1
    finding_id = (await api.get(scan + "/findings")).json()["items"][0]["id"]
    prediction_url = f"{API}/findings/{finding_id}/ml-prediction"

    unavailable = (await api.post(prediction_url)).json()
    assert unavailable["status"] == "unavailable" and unavailable["ranking_score"] is None
    assert unavailable["deterministic_risk_score"] is None
    assessed = (await api.post(scan + "/prioritize")).json()["highest_priority_findings"][0]
    summary = (await api.get(scan + "/ml-summary?limit=1")).json()
    assert summary["total"] == 1 and summary["model_available"] is False
    assert summary["items"][0]["deterministic_risk_score"] == assessed["score"]
    assert (await api.post(prediction_url)).json() == summary["items"][0]
    current = (await api.get(scan + "/prioritized-findings")).json()["items"][0]
    assert current["id"] == assessed["id"] and current["score"] == assessed["score"]
    assert (await api.post(f"{API}/findings/{uuid4()}/ml-prediction")).status_code == 404
    assert (await api.get(f"{API}/scans/{uuid4()}/ml-summary")).status_code == 404


@pytest.mark.asyncio
async def test_api_fallback_if_report_is_missing(api: httpx.AsyncClient, monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr("app.api.ml.get_model_info", lambda: load_model_info(tmp_path / "missing.json"))
    response = await api.get(f"{API}/ml/model-info")
    assert response.status_code == 200 and response.json()["version"] is None
    assert response.json()["available"] is False

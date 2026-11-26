import argparse
import csv
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import UTC, date, datetime, time, timedelta
import gzip
from hashlib import sha256
import json
from math import isfinite
from pathlib import Path
import re
from typing import Any, Iterable

from app.ml.sources import (
    DATA_DIR, EPSS_VERSION, KEV_COMMIT, NVD_END, NVD_START, OUTPUT_DIR, SCORE_DATES, nvd_windows, write_json,
)

HORIZON = 90
TEST_START = date(2026, 2, 1)
CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
FEATURES = {
    "epss": "EPSS on the prediction date",
    "epss_percentile": "FIRST percentile on the prediction date",
    "epss_previous": "EPSS from the preceding monthly snapshot",
    "epss_delta": "Current EPSS minus preceding snapshot EPSS",
    "cvss": "Base score from the initial NVD receipt event, using a v3 or v4 vector",
    "nvd_age_days": "Calendar days since the first observed NVD receipt event",
}


def timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def cve_id(value: str) -> str:
    value = value.strip().upper()
    if not CVE_ID.fullmatch(value):
        raise ValueError(f"Invalid CVE identifier: {value[:40]}")
    return value


def probability(value: str | None) -> float | None:
    if value is None or value.strip() == "":
        return None
    number = float(value)
    if not isfinite(number) or not 0 <= number <= 1:
        raise ValueError("EPSS values must fall within [0, 1].")
    return number


@dataclass
class Snapshot:
    day: date
    observed_at: datetime
    values: dict[str, tuple[float | None, float | None]]
    duplicates: int = 0


@dataclass(frozen=True)
class Receipt:
    received_at: datetime
    event_id: str
    cvss: float | None
    cvss_version: str | None


@dataclass(frozen=True)
class Row:
    cve: str
    prediction_date: date
    epss_observed_at: datetime
    prior_epss_observed_at: datetime
    nvd_received_at: datetime | None
    nvd_event_id: str | None
    cvss_version: str | None
    epss: float
    epss_percentile: float | None
    epss_previous: float | None
    epss_delta: float | None
    cvss: float | None
    nvd_age_days: int | None
    kev_as_of_prediction: int
    kev_date_added: date | None
    label_end: date
    label: int
    split: str


def read_snapshot(path: Path, expected: date) -> Snapshot:
    with gzip.open(path, "rt", encoding="utf-8-sig", newline="") as handle:
        fields = dict(item.split(":", 1) for item in handle.readline().strip().lstrip("#").split(","))
        observed = timestamp(fields["score_date"])
        if observed.date() != expected or fields["model_version"] != EPSS_VERSION:
            raise ValueError(f"Unexpected EPSS date or version in {path.name}.")
        rows = csv.DictReader(handle)
        if rows.fieldnames != ["cve", "epss", "percentile"]:
            raise ValueError(f"Unexpected EPSS columns in {path.name}.")
        snapshot = Snapshot(expected, observed, {})
        for row in rows:
            identifier = cve_id(row["cve"])
            scores = probability(row["epss"]), probability(row["percentile"])
            if identifier in snapshot.values:
                if snapshot.values[identifier] != scores:
                    raise ValueError(f"Conflicting EPSS duplicates for {identifier} in {path.name}.")
                snapshot.duplicates += 1
                continue
            snapshot.values[identifier] = scores
        if not snapshot.values:
            raise ValueError(f"The EPSS snapshot {path.name} is empty.")
    return snapshot


def read_kev(path: Path) -> tuple[dict[str, date], datetime]:
    document = json.loads(path.read_text(encoding="utf-8-sig"))
    released = timestamp(document["dateReleased"])
    entries = document["vulnerabilities"]
    added: dict[str, date] = {}
    for row in entries:
        identifier = cve_id(row["cveID"])
        day = date.fromisoformat(row["dateAdded"])
        if day > released.date() or (identifier in added and added[identifier] != day):
            raise ValueError("Inconsistent KEV record dates.")
        added[identifier] = day
    if len(added) != document["count"] or len(entries) != document["count"] or not added:
        raise ValueError("KEV source catalog count does not match its unique IDs.")
    return added, released


def historic_cvss(vectors: list[dict[str, str]]) -> tuple[float | None, str | None]:
    from cvss import CVSS3, CVSS4
    from cvss.exceptions import CVSS3Error, CVSS4Error

    versions = {"CVSS V4.0": (3, "4.0"), "CVSS V3.1": (2, "3.1"), "CVSS V3.0": (1, "3.0")}
    cvss4_base = {"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}
    choices: list[tuple[int, float, str]] = []
    for item in vectors:
        if item["version"] not in versions:
            continue
        priority, version = versions[item["version"]]
        value = item["value"].strip().strip("()")
        prefix = f"CVSS:{version}/"
        if value.startswith(prefix):
            value = value[len(prefix):]
        try:
            if version == "4.0":
                value = "/".join(part for part in value.split("/") if part.partition(":")[0] in cvss4_base)
                score = CVSS4(prefix + value).scores()[0]
            else:
                score = CVSS3(prefix + value).scores()[0]
        except (CVSS3Error, CVSS4Error, ValueError):
            continue
        choices.append((priority, score, version))
    if not choices:
        return None, None
    _, score, version = max(choices)
    return score, version


def read_history(cache: Path) -> tuple[dict[str, Receipt], list[dict[str, Any]]]:
    receipts: dict[str, dict[str, Any]] = {}
    sources = []
    for start, end in nvd_windows(NVD_START, NVD_END):
        path = cache / f"nvd-received-{start}-{end}.json"
        contents = path.read_bytes()
        window = json.loads(contents)
        if window["start"] != str(start) or window["end"] != str(end):
            raise ValueError("NVD cache window metadata is inconsistent.")
        if not window["pages"]:
            raise ValueError("NVD cache has no upstream page provenance.")
        sources.append({
            "file": path.name, "sha256": sha256(contents).hexdigest(), "event_count": len(window["events"]),
            "pages": window["pages"],
        })
        for row in window["events"]:
            cve = cve_id(row["cve"])
            received = timestamp(row["received_at"])
            if not start <= received.date() <= end:
                raise ValueError("NVD cache contains an event outside its source window.")
            previous = receipts.get(cve)
            if previous is None or (received, row["event_id"]) < (
                timestamp(previous["received_at"]), previous["event_id"],
            ):
                receipts[cve] = row
    return {
        cve: Receipt(timestamp(row["received_at"]), row["event_id"], *historic_cvss(row["vectors"]))
        for cve, row in receipts.items()
    }, sources


def prepare(
    snapshots: Iterable[Snapshot], kev: dict[str, date], cutoff: date, receipts: dict[str, Receipt],
    *, test_start: date = TEST_START, horizon: int = HORIZON,
) -> tuple[list[Row], dict[str, int]]:
    if horizon <= 0:
        raise ValueError("Forecast horizon must be positive.")
    stats: Counter[str] = Counter()
    rows: list[Row] = []
    seen: set[str] = set()
    previous: Snapshot | None = None
    new_in_previous: set[str] = set()
    for current in snapshots:
        if current.observed_at.date() != current.day or (previous and current.day <= previous.day):
            raise ValueError("Score snapshots must be strictly chronological and dated.")
        stats["duplicate_source_rows"] += current.duplicates
        new = set(current.values) - seen
        if previous:
            as_of = datetime.combine(current.day, time.max, UTC)
            label_end = current.day + timedelta(days=horizon)
            split = "test" if current.day >= test_start else "train" if label_end < test_start else "embargo"
            for cve in sorted(new_in_previous):
                if cve not in current.values:
                    stats["missing_prediction_snapshot_row"] += 1
                    continue
                added = kev.get(cve)
                if added is not None and added <= current.day:
                    stats["already_in_kev"] += 1
                    continue
                if label_end > cutoff:
                    stats["censored"] += 1
                    continue
                epss, percentile = current.values[cve]
                if epss is None:
                    stats["missing_prediction_epss"] += 1
                    continue
                prior, _ = previous.values[cve]
                receipt = receipts.get(cve)
                if receipt and receipt.received_at > as_of:
                    receipt = None
                rows.append(Row(
                    cve=cve, prediction_date=current.day, epss_observed_at=current.observed_at,
                    prior_epss_observed_at=previous.observed_at,
                    nvd_received_at=receipt.received_at if receipt else None,
                    nvd_event_id=receipt.event_id if receipt else None,
                    cvss_version=receipt.cvss_version if receipt else None,
                    epss=epss, epss_percentile=percentile, epss_previous=prior,
                    epss_delta=epss - prior if prior is not None else None,
                    cvss=receipt.cvss if receipt else None,
                    nvd_age_days=(current.day - receipt.received_at.date()).days if receipt else None,
                    kev_as_of_prediction=0, kev_date_added=added, label_end=label_end,
                    label=int(added is not None and current.day < added <= label_end), split=split,
                ))
        new_in_previous = new if previous else set()
        seen.update(new)
        previous = current
    if len(rows) != len({row.cve for row in rows}):
        raise ValueError("Expected a single observation per CVE.")
    return rows, dict(stats)


def dataset_metadata(rows: list[Row]) -> dict[str, Any]:
    result = {}
    for split in ("train", "embargo", "test"):
        selected = [row for row in rows if row.split == split]
        if not selected:
            result[split] = {"rows": 0, "positive": 0, "negative": 0}
            continue
        positive = sum(row.label for row in selected)
        result[split] = {
            "rows": len(selected), "positive": positive, "negative": len(selected) - positive,
            "start": str(min(row.prediction_date for row in selected)),
            "end": str(max(row.prediction_date for row in selected)),
            "missing": {feature: sum(getattr(row, feature) is None for row in selected) for feature in FEATURES},
        }
    return result


def sources_for(cache: Path, filenames: list[str]) -> list[dict[str, Any]]:
    recorded = []
    for filename in filenames:
        path = cache / filename
        record = json.loads(path.with_suffix(path.suffix + ".source.json").read_text(encoding="utf-8"))
        if record["sha256"] != sha256(path.read_bytes()).hexdigest():
            raise ValueError(f"Source checksum mismatch: {filename}")
        recorded.append({"file": filename, **record})
    return recorded


def build(cache: Path, output: Path) -> dict[str, Any]:
    epss_files = [f"epss-{day}.csv.gz" for day in SCORE_DATES]
    downloads = sources_for(cache, [*epss_files, "kev.json"])
    kev, release = read_kev(cache / "kev.json")
    cutoff = release.date() - timedelta(days=1)
    receipts, history_sources = read_history(cache)
    snapshots = (read_snapshot(cache / filename, day) for filename, day in zip(epss_files, SCORE_DATES, strict=True))
    rows, excluded = prepare(snapshots, kev, cutoff, receipts)
    if not rows:
        raise ValueError("No eligible dated observations were produced.")

    output.mkdir(parents=True, exist_ok=True)
    dataset = output / "dataset.csv"
    pending = dataset.with_suffix(".csv.tmp")
    with pending.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(asdict(rows[0])), lineterminator="\n")
        writer.writeheader()
        writer.writerows(asdict(row) for row in rows)
    pending.replace(dataset)
    metadata = {
        "dataset_sha256": sha256(dataset.read_bytes()).hexdigest(),
        "epss_version": EPSS_VERSION,
        "kev_commit": KEV_COMMIT, "kev_released_at": release.isoformat(),
        "label_cutoff": str(cutoff), "horizon_days": HORIZON, "test_start": str(TEST_START),
        "score_dates": [str(day) for day in SCORE_DATES], "nvd_event": "New CVE Received",
        "nvd_window": [str(NVD_START), str(NVD_END)], "feature_definitions": FEATURES,
        "partitions": dataset_metadata(rows), "exclusions": excluded,
        "sources": {"downloads": downloads, "nvd_windows": history_sources},
    }
    write_json(output / "dataset-metadata.json", metadata)
    return metadata


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Prepare a point-in-time KEV dataset from the source cache.")
    parser.add_argument("--cache", type=Path, default=DATA_DIR)
    parser.add_argument("--output", type=Path, default=OUTPUT_DIR)
    args = parser.parse_args()
    metadata = build(args.cache, args.output)
    print(json.dumps(metadata["partitions"], indent=2))

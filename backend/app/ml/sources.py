import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
from time import monotonic, sleep
from typing import Any

import httpx

REPOSITORY = Path(__file__).resolve().parents[3]
DATA_DIR = REPOSITORY / ".ml-data"
OUTPUT_DIR = REPOSITORY / ".ml-output"
SCORE_DATES = tuple(date(year, month, 1) for year, months in (
    (2025, range(4, 13)), (2026, range(1, 7)),
) for month in months)
EPSS_VERSION = "v2025.03.14"
KEV_COMMIT = "9f0c5cb0ba6c91737932f0d6a58aa6059c559dfd"
KEV_URL = f"https://raw.githubusercontent.com/cisagov/kev-data/{KEV_COMMIT}/known_exploited_vulnerabilities.json"
NVD_HISTORY = "https://services.nvd.nist.gov/rest/json/cvehistory/2.0"
EPSS_ARCHIVE = "https://epss.empiricalsecurity.com/epss_scores-{day}.csv.gz"
NVD_START = date(2025, 3, 17)
NVD_END = SCORE_DATES[-1]
MAX_BYTES = 32 * 1024 * 1024


def write_json(path: Path, payload: Any) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=True, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    temporary.replace(path)


def fetch(client: httpx.Client, url: str, **kwargs: Any) -> tuple[bytes, dict[str, str]]:
    for attempt in range(3):
        try:
            with client.stream("GET", url, **kwargs) as response:
                if response.status_code in {429, 500, 502, 503, 504}:
                    delay_header = response.headers.get("Retry-After", "")
                    if delay_header and not delay_header.isdecimal():
                        response.raise_for_status()
                    delay = max(7.0 * (attempt + 1), float(delay_header) if delay_header else 0)
                    if delay > 60 or attempt == 2:
                        response.raise_for_status()
                else:
                    response.raise_for_status()
                    body = bytearray()
                    for chunk in response.iter_bytes():
                        body.extend(chunk)
                        if len(body) > MAX_BYTES:
                            raise ValueError("Historical response exceeded the configured size limit.")
                    contents = bytes(body)
                    return contents, {
                        "url": str(response.request.url),
                        "retrieved_at": datetime.now(UTC).isoformat(),
                        "sha256": sha256(contents).hexdigest(),
                    }
        except httpx.TransportError:
            if attempt == 2:
                raise
            delay = 7.0 * (attempt + 1)
        sleep(delay)
    raise AssertionError("Request retries exhausted.")


def cache_file(client: httpx.Client, path: Path, url: str) -> dict[str, str]:
    provenance = path.with_suffix(path.suffix + ".source.json")
    if path.exists() and provenance.exists():
        record = json.loads(provenance.read_text(encoding="utf-8"))
        if record["sha256"] != sha256(path.read_bytes()).hexdigest():
            raise ValueError(f"Cached file checksum mismatch: {path.name}")
        return record
    contents, record = fetch(client, url)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_bytes(contents)
    temporary.replace(path)
    write_json(provenance, record)
    return record


def compact_changes(page: dict[str, Any], start: date, end: date) -> list[dict[str, Any]]:
    result = []
    for entry in page["cveChanges"]:
        change = entry["change"]
        created = datetime.fromisoformat(change["created"]).date()
        if not start <= created <= end or change["eventName"] != "New CVE Received":
            raise ValueError("NVD returned an event outside the requested window or type.")
        result.append({
            "cve": change["cveId"],
            "event_id": change["cveChangeId"],
            "received_at": change["created"],
            "source": change["sourceIdentifier"],
            "vectors": [
                {"version": item["type"], "value": item["newValue"]}
                for item in change["details"]
                if item["action"] == "Added" and item["type"].startswith("CVSS ")
                and isinstance(item.get("newValue"), str)
            ],
        })
    return result


def nvd_windows(start: date, end: date):
    while start <= end:
        last = min(start + timedelta(days=59), end)
        yield start, last
        start = last + timedelta(days=1)


def download_nvd(client: httpx.Client, cache: Path, key: str | None) -> list[str]:
    next_request = 0.0
    files = []
    for start, end in nvd_windows(NVD_START, NVD_END):
        name = f"nvd-received-{start}-{end}.json"
        path = cache / name
        files.append(name)
        if path.exists():
            continue
        pages, events = [], []
        total = None
        while total is None or len(events) < total:
            if next_request > monotonic():
                sleep(max(0, next_request - monotonic()))
            offset = len(events)
            next_request = monotonic() + (0.7 if key else 6.2)
            contents, provenance = fetch(client, NVD_HISTORY, params={
                "eventName": "New CVE Received",
                "changeStartDate": f"{start}T00:00:00.000Z",
                "changeEndDate": f"{end}T23:59:59.999Z",
                "startIndex": offset,
                "resultsPerPage": 3000,
            }, headers={"apiKey": key} if key else {})
            page = json.loads(contents)
            returned = page.get("totalResults")
            if page["startIndex"] != offset or not isinstance(returned, int) or (total is not None and total != returned):
                raise ValueError(f"NVD pagination changed in window {start}–{end}.")
            total = returned
            items = compact_changes(page, start, end)
            if (not items and offset < total) or offset + len(items) > total:
                raise ValueError("Incomplete or oversized NVD history page.")
            events.extend(items)
            pages.append(provenance)
        if len({event["event_id"] for event in events}) != len(events):
            raise ValueError("NVD returned duplicate historical events across pages.")
        write_json(path, {"start": str(start), "end": str(end), "pages": pages, "events": events})
        print(f"NVD {start} through {end}: {len(events):,} historic receipt events", flush=True)
    return files


def download(cache: Path = DATA_DIR) -> None:
    from app.core.config import get_settings

    cache.mkdir(parents=True, exist_ok=True)
    with httpx.Client(timeout=httpx.Timeout(45.0, connect=12.0), follow_redirects=True) as client:
        entries = [(f"epss-{day}.csv.gz", EPSS_ARCHIVE.format(day=day)) for day in SCORE_DATES]
        entries.append(("kev.json", KEV_URL))

        def get(entry: tuple[str, str]) -> None:
            name, url = entry
            cache_file(client, cache / name, url)
            print(f"Ready: {name}", flush=True)

        with ThreadPoolExecutor(max_workers=2) as workers:
            list(workers.map(get, entries))
        secret = get_settings().nvd_api_key
        download_nvd(client, cache, secret.get_secret_value() if secret else None)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Acquire dated EPSS, pinned CISA KEV, and NVD receipt history.")
    parser.add_argument("--cache", type=Path, default=DATA_DIR)
    download(parser.parse_args().cache)

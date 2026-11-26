from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from itertools import batched
from typing import Annotated, Any

from pydantic import AwareDatetime, BaseModel, Field, StringConstraints, ValidationError

from app.services.intelligence.http import ResponseCache, Snapshot, SourceError, SourceHTTP
from app.services.intelligence.osv import CVE_PATTERN, severity_label

KEV_API = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
EPSS_API = "https://api.first.org/data/v1/epss"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_TTL = timedelta(hours=1)
EPSS_TTL = timedelta(hours=1)
NVD_TTL = timedelta(hours=6)
Cve = Annotated[str, StringConstraints(pattern=f"^{CVE_PATTERN}$")]
Probability = Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]


@dataclass(frozen=True)
class SourceEvidence:
    source: str
    external_id: str
    url: str
    snapshot: Snapshot
    source_timestamp: datetime | None


class KevEntry(BaseModel):
    cveID: Cve
    dateAdded: date
    requiredAction: str
    dueDate: date | None = None


class KevCatalog(BaseModel):
    catalogVersion: str
    dateReleased: AwareDatetime
    count: int = Field(ge=0)
    vulnerabilities: list[KevEntry]


class EpssEntry(BaseModel):
    cve: Cve
    epss: Probability
    percentile: Probability | None = None
    date: date


class EpssResponse(BaseModel):
    status: str
    total: int = Field(ge=0)
    offset: int = Field(ge=0)
    data: list[EpssEntry]


class CvssData(BaseModel):
    version: str
    vectorString: str
    baseScore: float = Field(ge=0, le=10, allow_inf_nan=False)
    baseSeverity: str | None = None


class CvssMetric(BaseModel):
    source: str
    type: str
    cvssData: CvssData
    baseSeverity: str | None = None


class NvdMetrics(BaseModel):
    cvssMetricV2: list[CvssMetric] = Field(default_factory=list)
    cvssMetricV30: list[CvssMetric] = Field(default_factory=list)
    cvssMetricV31: list[CvssMetric] = Field(default_factory=list)
    cvssMetricV40: list[CvssMetric] = Field(default_factory=list)


class NvdReference(BaseModel):
    url: str
    source: str | None = None
    tags: list[str] = Field(default_factory=list)


class NvdDescription(BaseModel):
    lang: str
    value: str


class NvdWeakness(BaseModel):
    source: str
    type: str
    description: list[NvdDescription]


class NvdCve(BaseModel):
    id: Cve
    published: datetime
    lastModified: datetime
    vulnStatus: str | None = None
    metrics: NvdMetrics = Field(default_factory=NvdMetrics)
    weaknesses: list[NvdWeakness] = Field(default_factory=list)
    references: list[NvdReference] = Field(default_factory=list)


class NvdWrapper(BaseModel):
    cve: NvdCve


class NvdResponse(BaseModel):
    totalResults: int = Field(ge=0)
    startIndex: int = Field(ge=0)
    vulnerabilities: list[NvdWrapper]


def utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def date_at_utc(value: date) -> datetime:
    return datetime.combine(value, time.min, UTC)


def evidence_from_snapshot(source: str, cve: str, snapshot: Snapshot) -> SourceEvidence:
    payload = snapshot.payload
    if source == "kev":
        timestamp = datetime.fromisoformat(payload["catalog_released"])
        url = payload["catalog_url"]
    elif source == "epss":
        timestamp = date_at_utc(date.fromisoformat(payload["date"]))
        url = f"{EPSS_API}?cve={cve}"
    else:
        timestamp = datetime.fromisoformat(payload["published"])
        url = f"https://nvd.nist.gov/vuln/detail/{cve}"
    return SourceEvidence(source, cve, url, snapshot, timestamp)


class Enrichment:
    def __init__(self, http: SourceHTTP, cache: ResponseCache, nvd_key: str | None) -> None:
        self.http = http
        self.cache = cache
        self.nvd_key = nvd_key

    def lookup(self, cves: set[str]) -> dict[str, dict[str, SourceEvidence]]:
        result: dict[str, dict[str, SourceEvidence]] = {source: {} for source in ("kev", "epss", "nvd")}
        if not cves:
            return result
        for source, lookup in (("kev", self.kev), ("epss", self.epss), ("nvd", self.nvd)):
            for cve, snapshot in lookup(sorted(cves)).items():
                result[source][cve] = evidence_from_snapshot(source, cve, snapshot)
        return result

    def kev(self, cves: list[str]) -> dict[str, Snapshot]:
        cache_key = ("kev-catalog",)
        catalog = self.cache.get(cache_key)
        if catalog is None:
            errors = []
            for source, url in (("kev", KEV_API), ("kev-mirror", KEV_MIRROR)):
                try:
                    document, retrieved = self.http.request(source, "GET", url)
                    parsed = KevCatalog.model_validate(document)
                    items = dict(zip(
                        (item.cveID for item in parsed.vulnerabilities),
                        document["vulnerabilities"],
                        strict=True,
                    ))
                    if len(items) != parsed.count or not items or len(parsed.vulnerabilities) != len(items):
                        raise SourceError("KEV catalog count is inconsistent.")
                    catalog = Snapshot.new(
                        {"url": url, "version": parsed.catalogVersion,
                         "released": parsed.dateReleased.isoformat(), "entries": items},
                        KEV_TTL, retrieved,
                    )
                    self.cache.put(cache_key, catalog)
                    break
                except SourceError as exc:
                    errors.append(str(exc))
                except ValidationError:
                    errors.append("Invalid KEV catalog response.")
            if catalog is None:
                for error in errors:
                    self.http.record("kev", error)
                return {}
        raw = catalog.payload
        return {
            cve: Snapshot(
                {
                    "listed": cve in raw["entries"],
                    "entry": raw["entries"].get(cve),
                    "catalog_version": raw["version"],
                    "catalog_released": raw["released"],
                    "catalog_url": raw["url"],
                },
                catalog.retrieved_at, catalog.expires_at,
            )
            for cve in cves
        }

    def epss(self, cves: list[str]) -> dict[str, Snapshot]:
        result: dict[str, Snapshot] = {}
        missing = self.read_cache("epss", cves, result)
        for batch in batched(missing, 50):
            try:
                entries: dict[str, Snapshot] = {}
                offset = 0
                for _ in range(5):
                    raw, retrieved = self.http.request(
                        "epss", "GET", EPSS_API,
                        params={"cve": ",".join(batch), "limit": len(batch), "offset": offset},
                    )
                    page = EpssResponse.model_validate(raw)
                    if (
                        page.status != "OK" or page.offset != offset
                        or page.total > len(batch) or offset + len(page.data) > page.total
                    ):
                        raise SourceError("EPSS response pagination is inconsistent.")
                    for row in page.data:
                        if row.cve not in batch or row.cve in entries:
                            raise SourceError("EPSS returned an unexpected or duplicate CVE.")
                        entries[row.cve] = Snapshot.new(row.model_dump(mode="json"), EPSS_TTL, retrieved)
                    offset += len(page.data)
                    if offset == page.total:
                        break
                    if not page.data:
                        raise SourceError("EPSS returned an incomplete page.")
                else:
                    raise SourceError("EPSS pagination limit reached.")
                result.update(entries)
                for cve in batch:
                    self.cache.put(("epss", cve), entries.get(cve) or Snapshot.new(None, EPSS_TTL, retrieved))
            except SourceError as exc:
                self.http.record("epss", str(exc))
            except ValidationError:
                self.http.record("epss", "Invalid EPSS response.")
        return result

    def nvd(self, cves: list[str]) -> dict[str, Snapshot]:
        result: dict[str, Snapshot] = {}
        missing = self.read_cache("nvd", cves, result)
        headers = {"apiKey": self.nvd_key} if self.nvd_key else {}
        for batch in batched(missing, 25):
            try:
                raw, retrieved = self.http.request(
                    "nvd", "GET", NVD_API, params={"cveIds": ",".join(batch)}, headers=headers,
                )
                page = NvdResponse.model_validate(raw)
                if page.startIndex != 0 or page.totalResults != len(page.vulnerabilities):
                    raise SourceError("NVD returned an incomplete CVE result.")
                entries: dict[str, Snapshot] = {}
                seen: set[str] = set()
                for wrapper, source_raw in zip(page.vulnerabilities, raw["vulnerabilities"], strict=True):
                    row = wrapper.cve
                    if row.id not in batch or row.id in seen:
                        raise SourceError("NVD returned an unexpected or duplicate CVE.")
                    seen.add(row.id)
                    if row.vulnStatus == "Rejected":
                        continue
                    metrics = row.metrics
                    scores = [
                        metric for group in (
                            metrics.cvssMetricV40, metrics.cvssMetricV31, metrics.cvssMetricV30, metrics.cvssMetricV2
                        ) for metric in sorted(group, key=lambda metric: metric.type != "Primary")
                    ]
                    entries[row.id] = Snapshot.new({
                        "published": utc(row.published).isoformat(),
                        "modified": utc(row.lastModified).isoformat(),
                        "severity": next((label for metric in scores if (
                            label := severity_label(metric.cvssData.baseSeverity or metric.baseSeverity)
                        ) is not None), None),
                        "cvss": [metric.model_dump() for metric in scores],
                        "cwes": sorted({
                            desc.value for weak in row.weaknesses for desc in weak.description
                            if desc.value.startswith("CWE-") and desc.value[4:].isdigit()
                        }),
                        "references": [reference.model_dump() for reference in row.references],
                        "raw": source_raw["cve"],
                    }, NVD_TTL, retrieved)
                result.update(entries)
                for cve in batch:
                    self.cache.put(("nvd", cve), entries.get(cve) or Snapshot.new(None, NVD_TTL, retrieved))
            except SourceError as exc:
                self.http.record("nvd", str(exc))
            except ValidationError:
                self.http.record("nvd", "Invalid NVD response.")
        return result

    def read_cache(self, source: str, cves: list[str], result: dict[str, Snapshot]) -> list[str]:
        missing = []
        for cve in cves:
            snapshot = self.cache.get((source, cve))
            if snapshot is None:
                missing.append(cve)
            elif snapshot.payload is not None:
                result[cve] = snapshot
        return missing

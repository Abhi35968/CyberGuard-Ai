import logging
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from itertools import batched
from hashlib import sha256
from typing import Any
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

import httpx
from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as postgres_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.inventory import Component, Scan
from app.models.vulnerabilities import (
    Evidence, Finding, FindingEvidence, Vulnerability, VulnerabilityAlias, VulnerabilityAnalysis,
)
from app.schemas.vulnerabilities import Coverage, VulnerabilitySummary
from app.services.intelligence.enrichment import Enrichment, SourceEvidence, utc
from app.services.intelligence.http import CACHE, ResponseCache, Snapshot, SourceError, SourceHTTP
from app.services.intelligence.osv import Match, OSV, OSV_API, OSVHit, OSVRecord, identifiers
from app.services.package_identity import PackageKey, component_identity

LEASE = timedelta(minutes=5)
SOURCES = ("kev", "epss", "nvd")
logger = logging.getLogger("uvicorn.error").getChild("analysis")


@dataclass
class AnalysisResult:
    matches: dict[PackageKey, list[Match]]
    keys: dict[UUID, PackageKey]
    statuses: dict[UUID, str]
    sources: dict[str, dict[str, SourceEvidence]]
    failures: dict[str, list[str]]
    query_snapshots: dict[PackageKey, Snapshot]
    reviewed_advisories: dict[str, tuple[OSVRecord, Snapshot]] = field(default_factory=dict)


def read_summary(scan_id: UUID, analysis: VulnerabilityAnalysis | None) -> VulnerabilitySummary:
    if analysis is None:
        return VulnerabilitySummary(scan_id=scan_id, status="not_started")
    timing = {"scan_id": scan_id, "started_at": utc(analysis.started_at)}
    status = analysis.status
    if status == "running" and utc(analysis.started_at) + LEASE <= datetime.now(UTC):
        status = "failed"
        return VulnerabilitySummary(
            **timing, status=status,
            source_failures={"analysis": ["The previous analysis was interrupted. Run it again."]},
        )
    return VulnerabilitySummary(
        **analysis.summary_json, **timing, status=status,
        analysis_timestamp=utc(analysis.completed_at) if analysis.completed_at else None,
    )


def lock_scan(db: Session, scan_id: UUID) -> Scan | None:
    return db.scalar(select(Scan).where(Scan.id == scan_id).with_for_update())


def claim(db: Session, scan_id: UUID) -> UUID | None:
    # The caller locks the scan row, including when its analysis row does not yet exist.
    analysis = db.get(VulnerabilityAnalysis, scan_id)
    if analysis is not None and read_summary(scan_id, analysis).status == "running":
        return None
    if analysis is None:
        analysis = VulnerabilityAnalysis(scan_id=scan_id)
        db.add(analysis)
    run_id = uuid4()
    analysis.run_id = run_id
    analysis.status = "running"
    analysis.started_at = datetime.now(UTC)
    analysis.completed_at = None
    analysis.summary_json = {}
    analysis.component_statuses = {}
    return run_id


def create_http_client() -> httpx.Client:
    return httpx.Client(
        headers={"User-Agent": "CyberGuardAI/0.1", "Accept": "application/json"},
        limits=httpx.Limits(max_connections=2, max_keepalive_connections=2),
        follow_redirects=False,
    )


def collect(
    components: list[Component], *, fresh: bool = False, review: dict[str, datetime] | None = None,
) -> AnalysisResult:
    keys: dict[UUID, PackageKey] = {}
    statuses: dict[UUID, str] = {}
    for component in components:
        key, reason = component_identity(component)
        if key is None:
            statuses[component.id] = reason
        else:
            keys[component.id] = key

    key = get_settings().nvd_api_key
    cache = ResponseCache() if fresh else CACHE
    query_snapshots: dict[PackageKey, Snapshot] = {}
    reviewed: dict[str, tuple[OSVRecord, Snapshot]] = {}
    with create_http_client() as client:
        http = SourceHTTP(client)
        osv = OSV(http, cache)
        matches, incomplete = osv.lookup(
            set(keys.values()), query_snapshots=query_snapshots if fresh else None,
        )
        cves = {
            cve for entries in matches.values() for match in entries
            for cve in identifiers(match.advisory)["cve"]
        }
        sources = Enrichment(http, cache, key.get_secret_value() if key else None).lookup(cves)
        if review and query_snapshots:
            reviewed = {
                item.advisory.id: (item.advisory, item.snapshot)
                for entries in matches.values() for item in entries
                if item.advisory.id in review and item.advisory.modified >= review[item.advisory.id]
            }
            missing = sorted(review.keys() - reviewed.keys())
            if len(missing) > 100:
                http.record("osv_review", "Advisory verification limit reached.")
            for advisory_id in missing[:100]:
                try:
                    reviewed[advisory_id] = osv.detail(OSVHit(id=advisory_id, modified=review[advisory_id]))
                except SourceError as exc:
                    http.record("osv_review", str(exc))
    for component_id, package in keys.items():
        if package in incomplete:
            statuses[component_id] = "partial" if matches[package] else "external_api_unavailable"
        else:
            statuses[component_id] = "vulnerability_found" if matches[package] else "no_vulnerability_found"
    failures = {source: sorted(reasons) for source, reasons in http.failures.items()}
    return AnalysisResult(matches, keys, statuses, sources, failures, query_snapshots, reviewed)


def evidence_row(item: SourceEvidence) -> dict[str, Any]:
    snap = item.snapshot
    key = f"{item.source}/{item.external_id}/{snap.retrieved_at.isoformat()}"
    return {
        "id": uuid5(NAMESPACE_URL, key),
        "source": item.source,
        "external_id": item.external_id,
        "url": item.url,
        "retrieved_at": snap.retrieved_at,
        "source_timestamp": item.source_timestamp,
        "expires_at": snap.expires_at,
        "payload": snap.payload,
    }


def insert_for(db: Session) -> Callable:
    # The PostgreSQL and isolated SQLite test dialects share the upsert interface.
    return sqlite_insert if db.get_bind().dialect.name == "sqlite" else postgres_insert


def persist_vulnerabilities(
    db: Session, advisories: dict[str, Match], rows: dict[UUID, dict[str, Any]]
) -> None:
    insert = insert_for(db)
    for batch in batched(sorted(rows), 100):
        db.execute(insert(Evidence).values([rows[key] for key in batch]).on_conflict_do_nothing(index_elements=["id"]))

    for osv_id, match in sorted(advisories.items()):
        record = match.advisory
        item = osv_evidence(match)
        statement = insert(Vulnerability).values(
            id=osv_id, summary=record.summary, details=record.details,
            affected=[affected.model_dump(mode="json") for affected in record.affected],
            severity=[severity.model_dump() for severity in record.severity],
            references=record.references, published_at=record.published,
            modified_at=record.modified, osv_evidence_id=evidence_row(item)["id"],
        )
        updated = db.scalar(statement.on_conflict_do_update(
            index_elements=["id"],
            set_={name: statement.excluded[name] for name in (
                "summary", "details", "affected", "severity", "references",
                "published_at", "modified_at", "osv_evidence_id",
            )},
            where=statement.excluded.modified_at >= Vulnerability.modified_at,
        ).returning(Vulnerability.id))
        if updated is None:
            continue
        db.execute(delete(VulnerabilityAlias).where(VulnerabilityAlias.vulnerability_id == osv_id))
        by_identifier = {alias: kind for kind, aliases in identifiers(record).items() for alias in aliases}
        db.execute(insert(VulnerabilityAlias), [
            {"vulnerability_id": osv_id, "identifier": alias, "kind": kind}
            for alias, kind in sorted(by_identifier.items())
        ])


def osv_evidence(match: Match) -> SourceEvidence:
    record = match.advisory
    return SourceEvidence("osv", record.id, f"{OSV_API}/vulns/{record.id}", match.snapshot, record.published)


def query_evidence(package: PackageKey, snapshot: Snapshot) -> SourceEvidence:
    identity = f"{package.ecosystem}/{package.name}@{package.version}"
    payload = {
        "ecosystem": package.ecosystem, "name": package.name,
        "version": package.version, "advisories": snapshot.payload,
    }
    return SourceEvidence(
        "osv_query", sha256(identity.encode()).hexdigest(), f"{OSV_API}/querybatch",
        Snapshot(payload, snapshot.retrieved_at, snapshot.expires_at), None,
    )


def signals(
    cves: list[str], sources: dict[str, dict[str, SourceEvidence]]
) -> tuple[bool | None, float | None, str | None, list[SourceEvidence]]:
    kev = [sources["kev"][cve].snapshot.payload["listed"] for cve in cves if cve in sources["kev"]]
    listed = True if any(kev) else False if cves and len(kev) == len(cves) else None
    epss = sources["epss"].get(cves[0]) if len(cves) == 1 else None
    nvd = sources["nvd"].get(cves[0]) if len(cves) == 1 else None
    evidence = [sources[source][cve] for source in SOURCES for cve in cves if cve in sources[source]]
    return (
        listed,
        epss.snapshot.payload["epss"] if epss else None,
        nvd.snapshot.payload["severity"] if nvd else None,
        evidence,
    )


def persist(db: Session, analysis: VulnerabilityAnalysis, result: AnalysisResult) -> None:
    rows: dict[UUID, dict[str, Any]] = {}
    known = {
        (finding.component_id, finding.vulnerability_id): finding
        for finding in db.scalars(select(Finding).where(Finding.scan_id == analysis.scan_id))
    }
    links: list[dict[str, UUID]] = []
    replace_links: list[UUID] = []
    advisories: dict[str, Match] = {}
    levels = dict.fromkeys(("critical", "high", "medium", "low", "none", "unknown"), 0)
    now = datetime.now(UTC)
    confirmed = 0
    for component_id, package in result.keys.items():
        for match in result.matches[package]:
            record = match.advisory
            ids = identifiers(record)
            kev, epss, nvd_severity, enrichment = signals(ids["cve"], result.sources)
            severity = match.severity or nvd_severity
            levels[severity or "unknown"] += 1
            confirmed += 1
            if record.id not in advisories or advisories[record.id].advisory.modified < record.modified:
                advisories[record.id] = match

            finding = known.pop((component_id, record.id), None)
            if finding is None:
                finding = Finding(
                    id=uuid4(), scan_id=analysis.scan_id, component_id=component_id,
                    vulnerability_id=record.id,
                )
            else:
                replace_links.append(finding.id)
            finding.match_status = "confirmed"
            finding.detected_at = now
            finding.severity = severity
            finding.match_details = {
                "identifiers": ids, "package_name": package.name, "package_version": package.version,
                "package_ecosystem": package.ecosystem, "summary": record.summary, "details": record.details,
                "affected_ranges": match.ranges, "fixed_versions": match.fixed,
                "kev": kev, "epss": epss,
                "osv_severity": match.severity_data,
            }
            db.add(finding)
            evidence = [osv_evidence(match), *enrichment]
            if match.query is not None:
                evidence.append(query_evidence(package, match.query))
            for item in evidence:
                row = evidence_row(item)
                rows[row["id"]] = row
                links.append({"finding_id": finding.id, "evidence_id": row["id"]})
    # Keep earlier successful evidence visible for components whose current run is incomplete.
    for (component_id, _), finding in known.items():
        if result.statuses.get(component_id) in {"partial", "external_api_unavailable"}:
            finding.match_status = "previously_confirmed"
        else:
            db.delete(finding)

    with db.no_autoflush:
        persist_vulnerabilities(db, advisories, rows)
        for batch in batched(replace_links, 500):
            db.execute(delete(FindingEvidence).where(FindingEvidence.finding_id.in_(batch)))
    db.flush()
    for batch in batched(links, 500):
        db.execute(insert_for(db)(FindingEvidence), list(batch))

    summary = build_summary(analysis.scan_id, result, advisories, levels, confirmed)
    analysis.status = summary.status
    analysis.summary_json = summary.model_dump(
        mode="json", exclude={"scan_id", "status", "started_at", "analysis_timestamp"}
    )
    analysis.completed_at = now
    analysis.component_statuses = {str(component_id): status for component_id, status in result.statuses.items()}


def build_summary(
    scan_id: UUID, result: AnalysisResult, advisories: dict[str, Match],
    levels: dict[str, int], confirmed: int,
) -> VulnerabilitySummary:
    outcomes = Counter(result.statuses.values())
    analyzed = outcomes["vulnerability_found"] + outcomes["no_vulnerability_found"]
    incomplete = outcomes["partial"] + outcomes["external_api_unavailable"]
    cves = {cve for match in advisories.values() for cve in identifiers(match.advisory)["cve"]}
    coverage = Coverage(
        cve_count=len(cves),
        available={source: len(result.sources[source]) for source in SOURCES},
        vulnerabilities_without_cve=sum(not identifiers(match.advisory)["cve"] for match in advisories.values()),
        incomplete=any(len(result.sources[source]) < len(cves) for source in SOURCES),
    )
    status = "completed"
    if incomplete and not analyzed and not confirmed:
        status = "unavailable"
    elif incomplete or result.failures or coverage.incomplete:
        status = "partial"
    has_results = bool(analyzed or confirmed)
    kev_data = result.sources["kev"]
    return VulnerabilitySummary(
        scan_id=scan_id, status=status, components_analyzed=analyzed,
        components_skipped=len(result.statuses) - len(result.keys),
        component_outcomes=dict(outcomes), vulnerabilities_detected=len(advisories) if has_results else None,
        findings_detected=confirmed if has_results else None,
        severity_counts=levels if has_results else None,
        kev_count=(sum(item.snapshot.payload["listed"] for item in kev_data.values())
                   if cves and len(kev_data) == len(cves) else None),
        enrichment_coverage=coverage, source_failures=result.failures,
    )


def analyze_background(scan_id: UUID, run_id: UUID, factory: Callable[[], Session]) -> None:
    logger.info("analysis_started scan_id=%s run_id=%s", scan_id, run_id)
    try:
        with factory() as db:
            components = list(db.scalars(select(Component).where(
                Component.scan_id == scan_id, Component.is_root.is_(False)
            )))
            db.expunge_all()
        result = collect(components)
        with factory() as db, db.begin():
            if lock_scan(db, scan_id) is None:
                return
            analysis = db.get(VulnerabilityAnalysis, scan_id)
            if analysis is None or analysis.run_id != run_id:
                return
            persist(db, analysis, result)
            status = analysis.status
        logger.info(
            "analysis_finished scan_id=%s run_id=%s status=%s source_failures=%s",
            scan_id, run_id, status, ",".join(sorted(result.failures)),
        )
    except Exception as exc:
        logger.error("analysis_failed scan_id=%s run_id=%s error=%s", scan_id, run_id, type(exc).__name__)
        try:
            with factory() as db, db.begin():
                if lock_scan(db, scan_id) is None:
                    return
                analysis = db.get(VulnerabilityAnalysis, scan_id)
                if analysis is not None and analysis.run_id == run_id:
                    analysis.status = "failed"
                    analysis.completed_at = datetime.now(UTC)
                    analysis.summary_json = {
                        "source_failures": {"analysis": ["Analysis did not finish. Run it again."]}
                    }
        except Exception as update_error:
            logger.error(
                "analysis_status_write_failed scan_id=%s error=%s",
                scan_id, type(update_error).__name__,
            )

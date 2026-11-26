from datetime import UTC, datetime
from threading import BoundedSemaphore
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.api.inventory import DbSession, EcosystemFilter, Limit, Offset, scan_or_404
from app.models.inventory import Component
from app.models.vulnerabilities import (
    Evidence, Finding, FindingEvidence, Vulnerability, VulnerabilityAlias, VulnerabilityAnalysis,
)
from app.schemas.inventory import InventoryPage
from app.schemas.vulnerabilities import (
    EvidenceRead, FindingDetail, FindingRead, VulnerabilityRead, VulnerabilitySummary,
)
from app.services.intelligence.analysis import analyze_background, claim, lock_scan, read_summary
from app.services.intelligence.enrichment import utc

router = APIRouter(prefix="/api/v1", tags=["vulnerabilities"])
ANALYSIS_SLOTS = BoundedSemaphore(2)


def run_analysis(scan_id: UUID, run_id: UUID, factory: sessionmaker[Session]) -> None:
    try:
        analyze_background(scan_id, run_id, factory)
    finally:
        ANALYSIS_SLOTS.release()


@router.post("/scans/{scan_id}/analyze", response_model=VulnerabilitySummary, status_code=202)
def start_analysis(scan_id: UUID, background: BackgroundTasks, db: DbSession) -> VulnerabilitySummary:
    if not ANALYSIS_SLOTS.acquire(blocking=False):
        scan_or_404(db, scan_id)
        current = read_summary(scan_id, db.get(VulnerabilityAnalysis, scan_id))
        if current.status == "running":
            return current
        raise HTTPException(429, "Analysis capacity is busy. Try again shortly.", headers={"Retry-After": "5"})
    scheduled = False
    try:
        with db.begin():
            if lock_scan(db, scan_id) is None:
                raise HTTPException(404, "Scan not found.")
            run_id = claim(db, scan_id)
            db.flush()
            summary = read_summary(scan_id, db.get(VulnerabilityAnalysis, scan_id))
        if run_id is not None:
            factory = sessionmaker(bind=db.get_bind(), expire_on_commit=False)
            background.add_task(run_analysis, scan_id, run_id, factory)
            scheduled = True
        return summary
    finally:
        if not scheduled:
            ANALYSIS_SLOTS.release()


@router.get("/scans/{scan_id}/vulnerability-summary", response_model=VulnerabilitySummary)
def vulnerability_summary(scan_id: UUID, db: DbSession) -> VulnerabilitySummary:
    scan_or_404(db, scan_id)
    return read_summary(scan_id, db.get(VulnerabilityAnalysis, scan_id))


def finding_fields(finding: Finding, status: str) -> FindingRead:
    match_status = "previously_confirmed" if status == "failed" else finding.match_status
    return FindingRead(
        **finding.match_details, id=finding.id, scan_id=finding.scan_id, component_id=finding.component_id,
        vulnerability_id=finding.vulnerability_id, match_status=match_status,
        detected_at=utc(finding.detected_at), severity=finding.severity,
    )


@router.get("/scans/{scan_id}/findings", response_model=InventoryPage[FindingRead])
def list_findings(
    scan_id: UUID, db: DbSession, offset: Offset = 0, limit: Limit = 50,
    ecosystem: EcosystemFilter | None = None,
) -> InventoryPage[FindingRead]:
    scan_or_404(db, scan_id)
    status = read_summary(scan_id, db.get(VulnerabilityAnalysis, scan_id)).status
    query = select(Finding).where(Finding.scan_id == scan_id)
    if ecosystem is not None:
        query = query.join(Component, Finding.component_id == Component.id).where(Component.ecosystem == ecosystem)
    total = db.scalar(select(func.count()).select_from(query.with_only_columns(Finding.id).subquery()))
    findings = db.scalars(query.order_by(Finding.id).offset(offset).limit(limit))
    return InventoryPage[FindingRead](
        items=[finding_fields(finding, status) for finding in findings],
        total=total or 0, offset=offset, limit=limit,
    )


def evidence_fields(evidence: Evidence) -> EvidenceRead:
    return EvidenceRead(
        id=evidence.id, source=evidence.source, external_id=evidence.external_id,
        url=evidence.url, retrieved_at=utc(evidence.retrieved_at),
        source_timestamp=utc(evidence.source_timestamp) if evidence.source_timestamp else None,
        expires_at=utc(evidence.expires_at),
        freshness="fresh" if utc(evidence.expires_at) > datetime.now(UTC) else "stale",
        payload=evidence.payload,
    )


@router.get("/findings/{finding_id}", response_model=FindingDetail)
def finding_detail(finding_id: UUID, db: DbSession) -> FindingDetail:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(404, "Finding not found.")
    status = read_summary(finding.scan_id, db.get(VulnerabilityAnalysis, finding.scan_id)).status
    query = (
        select(Evidence).join(FindingEvidence, FindingEvidence.evidence_id == Evidence.id)
        .where(FindingEvidence.finding_id == finding_id).order_by(Evidence.source, Evidence.external_id)
    )
    return FindingDetail(
        **finding_fields(finding, status).model_dump(),
        purl=db.scalar(select(Component.purl).where(Component.id == finding.component_id)),
        summary=finding.match_details["summary"],
        details=finding.match_details["details"],
        affected_ranges=finding.match_details["affected_ranges"],
        fixed_versions=finding.match_details["fixed_versions"],
        severity_information=finding.match_details["osv_severity"],
        evidence=[evidence_fields(evidence) for evidence in db.scalars(query)],
    )


@router.get("/vulnerabilities/{vulnerability_id}", response_model=VulnerabilityRead)
def vulnerability_detail(vulnerability_id: str, db: DbSession) -> VulnerabilityRead:
    record = db.get(Vulnerability, vulnerability_id)
    if record is None:
        raise HTTPException(404, "Vulnerability not found.")
    aliases: dict[str, list[str]] = {"osv": [record.id], "cve": [], "ghsa": [], "other": []}
    query = (
        select(VulnerabilityAlias).where(VulnerabilityAlias.vulnerability_id == record.id)
        .order_by(VulnerabilityAlias.identifier)
    )
    for alias in db.scalars(query):
        if alias.kind != "osv":
            aliases[alias.kind].append(alias.identifier)
    source = db.get(Evidence, record.osv_evidence_id)
    return VulnerabilityRead(
        id=record.id, summary=record.summary, details=record.details, affected=record.affected,
        severity=record.severity, references=record.references,
        published_at=utc(record.published_at) if record.published_at else None,
        modified_at=utc(record.modified_at), aliases=aliases, source=evidence_fields(source),
    )

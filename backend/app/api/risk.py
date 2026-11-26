import logging
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.inventory import DbSession, Limit, Offset, scan_or_404
from app.models.risk import DependencyImpact, RiskAssessment, RiskFactor
from app.models.vulnerabilities import Finding, VulnerabilityAnalysis
from app.schemas.inventory import InventoryPage
from app.schemas.risk import AssessmentDetail, AssessmentHistory, AssessmentRead, RiskSummary
from app.services.intelligence.analysis import lock_scan, read_summary
from app.services.intelligence.enrichment import utc
from app.services.risk.assess import prioritize
from app.services.risk.policy import POLICY

router = APIRouter(prefix="/api/v1", tags=["risk"])
logger = logging.getLogger("uvicorn.error").getChild("risk")


def assessment_fields(assessment: RiskAssessment, impact: DependencyImpact) -> AssessmentRead:
    return AssessmentRead(
        id=assessment.id, finding_id=assessment.finding_key, score=float(assessment.score),
        priority=assessment.priority, policy_version=assessment.policy_version, explanation=assessment.explanation,
        missing=assessment.missing, scored_at=utc(assessment.scored_at), impact=impact.snapshot,
        **assessment.finding_snapshot, **assessment.inputs,
    )


def latest_for_scan(scan_id: UUID):
    return (
        select(
            RiskAssessment.id.label("assessment_id"),
            RiskAssessment.finding_id.label("finding_id"),
            func.row_number().over(
                partition_by=RiskAssessment.finding_id,
                order_by=(RiskAssessment.scored_at.desc(), RiskAssessment.id.desc()),
            ).label("position"),
        )
        .join(Finding, Finding.id == RiskAssessment.finding_id)
        .where(RiskAssessment.scan_id == scan_id, RiskAssessment.finding_detected_at == Finding.detected_at)
        .subquery()
    )


def ranked_query(latest):
    return (
        select(RiskAssessment, DependencyImpact)
        .join(DependencyImpact, RiskAssessment.id == DependencyImpact.assessment_id)
        .join(latest, latest.c.assessment_id == RiskAssessment.id)
        .where(latest.c.position == 1)
    )


def summary(db: Session, scan_id: UUID) -> RiskSummary:
    latest = latest_for_scan(scan_id)
    total, kev_count = db.execute(select(
        func.count(),
        func.count().filter(Finding.match_details["kev"].as_boolean().is_(True)),
    ).select_from(Finding).where(Finding.scan_id == scan_id)).one()
    counts = dict.fromkeys(("critical", "high", "medium", "low"), 0)
    application_ids: set[str] = set()
    selected = (
        select(RiskAssessment.priority, RiskAssessment.inputs["affected_application_ids"])
        .join(latest, latest.c.assessment_id == RiskAssessment.id)
        .where(latest.c.position == 1)
    )
    for priority, affected in db.execute(selected):
        counts[priority] += 1
        application_ids.update(affected)
    assessed = sum(counts.values())
    highest = [
        assessment_fields(row, impact) for row, impact in db.execute(
            ranked_query(latest).order_by(RiskAssessment.score.desc(), RiskAssessment.id).limit(5)
        )
    ]
    return RiskSummary(
        total_findings=total, assessed_findings=assessed, priority_counts=counts, kev_findings=kev_count,
        affected_application_count=len(application_ids) if assessed else None,
        policy_version=highest[0].policy_version if highest else POLICY.version,
        highest_priority_findings=highest,
    )


@router.post("/scans/{scan_id}/prioritize", response_model=RiskSummary)
def prioritize_scan(scan_id: UUID, db: DbSession) -> RiskSummary:
    with db.begin():
        scan = lock_scan(db, scan_id)
        if scan is None:
            raise HTTPException(404, "Scan not found.")
        current = read_summary(scan_id, db.get(VulnerabilityAnalysis, scan_id))
        if current.status == "running":
            raise HTTPException(409, "Vulnerability analysis is running. Retry prioritization after it finishes.")
        count = prioritize(db, scan, retained_findings=current.status in {"failed", "unavailable"})
        response = summary(db, scan_id)
    logger.info("risk_prioritized scan_id=%s assessments=%d policy=%s", scan_id, count, POLICY.version)
    return response


@router.get("/scans/{scan_id}/risk-summary", response_model=RiskSummary)
def risk_summary(scan_id: UUID, db: DbSession) -> RiskSummary:
    scan_or_404(db, scan_id)
    return summary(db, scan_id)


@router.get("/scans/{scan_id}/prioritized-findings", response_model=InventoryPage[AssessmentRead])
def prioritized_findings(
    scan_id: UUID, db: DbSession, offset: Offset = 0, limit: Limit = 50,
    sort: Literal["risk", "cvss", "epss"] = "risk", direction: Literal["asc", "desc"] = "desc",
) -> InventoryPage[AssessmentRead]:
    scan_or_404(db, scan_id)
    latest = latest_for_scan(scan_id)
    total = db.scalar(select(func.count()).select_from(latest).where(latest.c.position == 1))
    column = {
        "risk": RiskAssessment.score,
        "cvss": RiskAssessment.inputs["cvss"]["score"].as_float(),
        "epss": RiskAssessment.inputs["epss"].as_float(),
    }[sort]
    ordering = column.asc() if direction == "asc" else column.desc()
    query = ranked_query(latest).order_by(ordering.nulls_last(), RiskAssessment.finding_key).offset(offset).limit(limit)
    return InventoryPage[AssessmentRead](
        items=[assessment_fields(row, impact) for row, impact in db.execute(query)],
        total=total or 0, offset=offset, limit=limit,
    )


@router.get("/findings/{finding_id}/risk-assessment", response_model=AssessmentHistory)
def risk_assessment(
    finding_id: UUID, db: DbSession, offset: Offset = 0, limit: Limit = 20,
) -> AssessmentHistory:
    finding = db.get(Finding, finding_id)
    scope = RiskAssessment.finding_key == finding_id
    total = db.scalar(select(func.count()).select_from(RiskAssessment).where(scope)) or 0
    if finding is None and not total:
        raise HTTPException(404, "Finding not found.")
    base = (
        select(RiskAssessment, DependencyImpact)
        .join(DependencyImpact, RiskAssessment.id == DependencyImpact.assessment_id)
        .where(scope)
    )
    order = (RiskAssessment.scored_at.desc(), RiskAssessment.id.desc())
    current = db.scalar(
        select(RiskAssessment.id).where(
            RiskAssessment.finding_id == finding.id, RiskAssessment.finding_detected_at == finding.detected_at,
        ).order_by(*order).limit(1)
    ) if finding else None
    rows = db.execute(base.order_by(*order).offset(offset).limit(limit)).all()
    by_id: dict[UUID, list[RiskFactor]] = {row.id: [] for row, _ in rows}
    if by_id:
        for factor in db.scalars(select(RiskFactor).where(
            RiskFactor.assessment_id.in_(by_id),
        ).order_by(RiskFactor.assessment_id, RiskFactor.position)):
            by_id[factor.assessment_id].append(factor)
    items = [
        AssessmentDetail(
            **assessment_fields(row, impact).model_dump(), policy=row.policy_json,
            factors=by_id[row.id],
        ) for row, impact in rows
    ]
    return AssessmentHistory(items=items, total=total, offset=offset, limit=limit, current_assessment_id=current)

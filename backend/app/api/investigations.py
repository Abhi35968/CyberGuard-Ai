from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.api.inventory import DbSession, Limit, Offset
from app.models.investigation import Investigation, InvestigationStep
from app.models.vulnerabilities import Finding
from app.schemas.inventory import InventoryPage
from app.schemas.investigation import (
    InvestigationRead, InvestigationReport, InvestigationRequest, InvestigationSummary,
    ReviewRead, ReviewRequest, StepRead,
)
from app.services.intelligence.analysis import lock_scan
from app.services.intelligence.enrichment import utc
from app.services.investigation.runner import ACTIVE, INTERRUPTED, SLOTS, effective_status, locked, run_investigation

router = APIRouter(prefix="/api/v1", tags=["investigations"])


def summary(row: Investigation) -> InvestigationSummary:
    status = effective_status(row)
    return InvestigationSummary(
        id=row.id, finding_id=row.finding_key, retry_of=row.retry_of, status=status,
        created_at=utc(row.created_at), updated_at=utc(row.updated_at),
        finished_at=utc(row.finished_at) if row.finished_at else None,
        error=INTERRUPTED if status == "failed" and row.status in ACTIVE else row.error,
    )


def detail(db: Session, row: Investigation) -> InvestigationRead:
    steps = db.scalars(
        select(InvestigationStep).where(InvestigationStep.investigation_id == row.id)
        .order_by(InvestigationStep.position)
    )
    return InvestigationRead(
        **summary(row).model_dump(),
        request=InvestigationRequest.model_validate(row.request_json),
        report=InvestigationReport.model_validate(row.report_json) if row.report_json else None,
        review=ReviewRead.model_validate(row.review_json) if row.review_json else None,
        steps=[StepRead(
            node=step.node, position=step.position, status=step.status,
            result=step.result, recorded_at=utc(step.recorded_at),
        ) for step in steps],
    )


@router.post("/findings/{finding_id}/investigate", response_model=InvestigationSummary, status_code=202)
def start_investigation(
    finding_id: UUID, background: BackgroundTasks, db: DbSession, request: InvestigationRequest | None = None,
) -> InvestigationSummary:
    request = request or InvestigationRequest()
    owns_slot = False
    scheduled = False
    try:
        with db.begin():
            finding = db.get(Finding, finding_id)
            if (
                finding is None or lock_scan(db, finding.scan_id) is None
                or db.get(Finding, finding_id, populate_existing=True) is None
            ):
                raise HTTPException(404, "Finding not found.")
            now = datetime.now(UTC)
            active = db.scalars(select(Investigation).where(
                Investigation.finding_key == finding_id, Investigation.status.in_(ACTIVE),
            ).order_by(Investigation.id).with_for_update()).all()
            for row in active:
                if effective_status(row) in ACTIVE:
                    return summary(row)
                row.status = "failed"
                row.error = INTERRUPTED
                row.finished_at = now
                row.updated_at = now
            if request.retry_of:
                previous = db.get(Investigation, request.retry_of)
                if previous is None or previous.finding_key != finding_id:
                    raise HTTPException(404, "Previous investigation not found for this finding.")
                if effective_status(previous) not in {"failed", "revision_requested"}:
                    raise HTTPException(409, "Only failed or revision-requested investigations can be retried.")
                if not request.notes and previous.review_json:
                    request = request.model_copy(update={"notes": previous.review_json.get("notes")})
            owns_slot = SLOTS.acquire(blocking=False)
            if not owns_slot:
                raise HTTPException(429, "Investigation capacity is busy. Try again shortly.", headers={"Retry-After": "5"})
            investigation = Investigation(
                finding_id=finding_id, finding_key=finding_id, retry_of=request.retry_of,
                request_json=request.model_dump(mode="json"), status="pending",
                created_at=now, updated_at=now,
            )
            db.add(investigation)
            db.flush()
            result = summary(investigation)
        factory = sessionmaker(bind=db.get_bind(), expire_on_commit=False)
        background.add_task(run_investigation, result.id, factory)
        scheduled = True
        return result
    finally:
        if owns_slot and not scheduled:
            SLOTS.release()


@router.get("/investigations/{investigation_id}", response_model=InvestigationRead)
def get_investigation(investigation_id: UUID, db: DbSession) -> InvestigationRead:
    row = db.get(Investigation, investigation_id)
    if row is None:
        raise HTTPException(404, "Investigation not found.")
    return detail(db, row)


@router.get("/findings/{finding_id}/investigations", response_model=InventoryPage[InvestigationSummary])
def investigations_for_finding(
    finding_id: UUID, db: DbSession, offset: Offset = 0, limit: Limit = 20,
) -> InventoryPage[InvestigationSummary]:
    scope = Investigation.finding_key == finding_id
    total = db.scalar(select(func.count()).select_from(Investigation).where(scope)) or 0
    if not total and db.get(Finding, finding_id) is None:
        raise HTTPException(404, "Finding not found.")
    query = select(Investigation).where(scope).order_by(
        Investigation.created_at.desc(), Investigation.id.desc()
    ).offset(offset).limit(limit)
    return InventoryPage[InvestigationSummary](
        items=[summary(row) for row in db.scalars(query)], total=total, offset=offset, limit=limit,
    )


@router.post("/investigations/{investigation_id}/review", response_model=InvestigationRead)
def review_investigation(investigation_id: UUID, payload: ReviewRequest, db: DbSession) -> InvestigationRead:
    with db.begin():
        row = locked(db, investigation_id)
        if row is None:
            raise HTTPException(404, "Investigation not found.")
        if row.status != "awaiting_review" or not row.report_json or not row.report_json.get("recommendations"):
            raise HTTPException(409, "This investigation has no pending proposal to review.")
        now = datetime.now(UTC)
        row.review_json = ReviewRead(**payload.model_dump(), reviewed_at=now).model_dump(mode="json")
        row.status = {
            "approve": "approved", "reject": "rejected", "request_revision": "revision_requested",
        }[payload.decision]
        row.updated_at = now
        return detail(db, row)

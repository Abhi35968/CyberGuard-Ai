from datetime import UTC, datetime
from threading import BoundedSemaphore
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.api.inventory import DbSession, Limit, Offset, application_or_404
from app.models.comparison import ComparisonItem, SbomComparison
from app.models.inventory import Scan
from app.schemas.comparison import (
    Change, Classification, CompareRequest, ComparisonRead, ComponentChange, DependencyChange, FindingComparison,
)
from app.schemas.inventory import InventoryPage
from app.services.comparison import ACTIVE, execute, expired, latest_pair, queue, read
from app.services.intelligence.enrichment import utc
from app.services.monitoring import locked_application

router = APIRouter(prefix="/api/v1", tags=["SBOM comparisons"])
SLOTS = BoundedSemaphore(2)


def scoped_scans(db: Session, application_id: UUID, payload: CompareRequest) -> None:
    if payload.original_scan_id == payload.replacement_scan_id:
        raise HTTPException(422, "Select two different scans.")
    original, replacement = db.get(Scan, payload.original_scan_id), db.get(Scan, payload.replacement_scan_id)
    if not original or not replacement or any(row.application_id != application_id for row in (original, replacement)):
        raise HTTPException(404, "Both scan IDs must belong to the selected application.")
    if any(row.status != "completed" or row.completed_at is None for row in (original, replacement)):
        raise HTTPException(409, "Both SBOM imports must be completed.")
    if utc(replacement.completed_at) < utc(original.completed_at):
        raise HTTPException(409, "The replacement SBOM must have been imported after the original.")


def run_comparison(comparison_id: UUID, factory: sessionmaker[Session]) -> None:
    try:
        execute(comparison_id, factory)
    finally:
        SLOTS.release()


def submit(db: Session, background: BackgroundTasks, application_id: UUID, payload: CompareRequest,
           retry_of: UUID | None = None) -> ComparisonRead:
    scheduled = False
    reserved = False
    try:
        with db.begin():
            if locked_application(db, application_id) is None:
                raise HTTPException(404, "Application not found.")
            scoped_scans(db, application_id, payload)
            latest = latest_pair(db, payload.original_scan_id, payload.replacement_scan_id)
            if latest:
                if retry_of is None or retry_of != latest.id:
                    return read(latest)
                now = datetime.now(UTC)
                if expired(latest, now):
                    latest.status = "failed"
                    latest.error = "The comparison was interrupted."
                    latest.completed_at = now
                    db.flush()
                if latest.status == "completed":
                    raise HTTPException(409, "A completed comparison cannot be retried.")
                if latest.status in ACTIVE:
                    return read(latest)
            reserved = SLOTS.acquire(blocking=False)
            if not reserved:
                raise HTTPException(429, "Comparison capacity is busy. Try again shortly.", headers={"Retry-After": "5"})
            row = queue(db, application_id, payload.original_scan_id, payload.replacement_scan_id, retry_of)
            outcome = read(row)
            factory = sessionmaker(db.get_bind(), expire_on_commit=False)
        background.add_task(run_comparison, outcome.id, factory)
        scheduled = True
        return outcome
    finally:
        if reserved and not scheduled:
            SLOTS.release()


def get_record(db: Session, comparison_id: UUID) -> SbomComparison:
    row = db.get(SbomComparison, comparison_id)
    if row is None:
        raise HTTPException(404, "SBOM comparison not found.")
    return row


@router.post("/applications/{application_id}/comparisons", status_code=202)
def start(application_id: UUID, payload: CompareRequest, background: BackgroundTasks, db: DbSession) -> ComparisonRead:
    return submit(db, background, application_id, payload)


@router.post("/comparisons/{comparison_id}/retry", status_code=202)
def retry(comparison_id: UUID, background: BackgroundTasks, db: DbSession) -> ComparisonRead:
    row = get_record(db, comparison_id)
    application_id = row.application_id
    payload = CompareRequest(original_scan_id=row.original_scan_id, replacement_scan_id=row.replacement_scan_id)
    db.rollback()
    return submit(db, background, application_id, payload, comparison_id)


@router.get("/applications/{application_id}/comparisons")
def history(application_id: UUID, db: DbSession, offset: Offset = 0, limit: Limit = 20) -> InventoryPage[ComparisonRead]:
    application_or_404(db, application_id)
    scope = SbomComparison.application_id == application_id
    total = db.scalar(select(func.count()).select_from(SbomComparison).where(scope)) or 0
    rows = db.scalars(select(SbomComparison).where(scope)
                      .order_by(SbomComparison.created_at.desc(), SbomComparison.id.desc()).offset(offset).limit(limit))
    return InventoryPage[ComparisonRead](items=[read(row) for row in rows], total=total, offset=offset, limit=limit)


@router.get("/comparisons/{comparison_id}")
def details(comparison_id: UUID, db: DbSession) -> ComparisonRead:
    return read(get_record(db, comparison_id))


def items[T: BaseModel](db: Session, comparison_id: UUID, kind: str, category: str | None,
                        schema: type[T], offset: int, limit: int) -> InventoryPage[T]:
    get_record(db, comparison_id)
    scope = [ComparisonItem.comparison_id == comparison_id, ComparisonItem.kind == kind]
    if category is not None:
        scope.append(ComparisonItem.category == category)
    total = db.scalar(select(func.count()).select_from(ComparisonItem).where(*scope)) or 0
    values = db.scalars(select(ComparisonItem.payload).where(*scope).order_by(ComparisonItem.position).offset(offset).limit(limit))
    return InventoryPage[T](items=[schema.model_validate(value) for value in values], total=total, offset=offset, limit=limit)


@router.get("/comparisons/{comparison_id}/components", response_model=InventoryPage[ComponentChange] | InventoryPage[DependencyChange])
def components(comparison_id: UUID, db: DbSession, offset: Offset = 0, limit: Limit = 20,
               kind: Literal["component", "dependency"] = "component", change: Change | Literal["relationship_changed"] | None = None):
    if kind == "dependency":
        return items(db, comparison_id, kind, change, DependencyChange, offset, limit)
    return items(db, comparison_id, kind, change, ComponentChange, offset, limit)


@router.get("/comparisons/{comparison_id}/findings")
@router.get("/comparisons/{comparison_id}/verification")
def findings(comparison_id: UUID, db: DbSession, offset: Offset = 0, limit: Limit = 20,
             classification: Classification | None = None) -> InventoryPage[FindingComparison]:
    return items(db, comparison_id, "finding", classification, FindingComparison, offset, limit)

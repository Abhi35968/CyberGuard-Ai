from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.inventory import DbSession, Limit, Offset, application_or_404
from app.models.inventory import Component
from app.models.monitoring import MonitoringAlert, MonitoringObservation, MonitoringRun, MonitoringSettings
from app.models.vulnerabilities import Evidence
from app.schemas.inventory import InventoryPage
from app.schemas.monitoring import AlertEvidence, AlertRead, Observation, ObservationRead, RunRead, SettingsRead, SettingsUpdate
from app.services.monitoring import MonitoringConflict, configure, enqueue, latest_completed_scan, locked_application

router = APIRouter(prefix="/api/v1", tags=["monitoring"])


def read_run(run: MonitoringRun) -> RunRead:
    data = RunRead.model_validate(run)
    data.assessment_complete = run.status == "completed"
    return data


def read_settings(db: Session, application_id: UUID) -> SettingsRead:
    row = db.get(MonitoringSettings, application_id)
    latest = db.scalar(select(MonitoringRun).where(MonitoringRun.application_id == application_id)
                       .order_by(MonitoringRun.created_at.desc(), MonitoringRun.id.desc()).limit(1))
    return SettingsRead(
        application_id=application_id, eligible=latest_completed_scan(db, application_id) is not None,
        enabled=row.enabled if row else False,
        interval_minutes=row.interval_minutes if row else 1440, risk_threshold=row.risk_threshold if row else 5,
        last_successful_at=row.last_successful_at if row else None, next_at=row.next_at if row else None,
        latest_status=latest.status if latest else None, latest_run=read_run(latest) if latest else None,
    )


def run_or_404(db: Session, run_id: UUID) -> MonitoringRun:
    run = db.get(MonitoringRun, run_id)
    if run is None:
        raise HTTPException(404, "Monitoring run not found.")
    return run


@router.get("/applications/{application_id}/monitoring")
def monitoring_settings(application_id: UUID, db: DbSession) -> SettingsRead:
    application_or_404(db, application_id)
    return read_settings(db, application_id)


@router.put("/applications/{application_id}/monitoring")
def configure_monitoring(application_id: UUID, payload: SettingsUpdate, db: DbSession) -> SettingsRead:
    with db.begin():
        if locked_application(db, application_id) is None:
            raise HTTPException(404, "Application not found.")
        try:
            configure(db, application_id, payload, datetime.now(UTC))
        except MonitoringConflict as exc:
            raise HTTPException(409, str(exc)) from exc
        db.flush()
        return read_settings(db, application_id)


@router.post("/applications/{application_id}/monitoring/run", status_code=202)
def request_run(application_id: UUID, db: DbSession) -> RunRead:
    with db.begin():
        if locked_application(db, application_id) is None:
            raise HTTPException(404, "Application not found.")
        try:
            return read_run(enqueue(db, application_id, datetime.now(UTC)))
        except MonitoringConflict as exc:
            raise HTTPException(409, str(exc)) from exc


@router.get("/applications/{application_id}/monitoring/runs")
def run_history(
    application_id: UUID, db: DbSession, offset: Offset = 0, limit: Limit = 20,
) -> InventoryPage[RunRead]:
    application_or_404(db, application_id)
    scope = MonitoringRun.application_id == application_id
    total = db.scalar(select(func.count()).select_from(MonitoringRun).where(scope)) or 0
    runs = db.scalars(select(MonitoringRun).where(scope)
                      .order_by(MonitoringRun.created_at.desc(), MonitoringRun.id.desc()).offset(offset).limit(limit))
    return InventoryPage[RunRead](items=[read_run(run) for run in runs], total=total, offset=offset, limit=limit)


@router.get("/monitoring/runs/{run_id}")
def get_run(run_id: UUID, db: DbSession) -> RunRead:
    return read_run(run_or_404(db, run_id))


@router.get("/monitoring/runs/{run_id}/observations")
def run_observations(
    run_id: UUID, db: DbSession, offset: Offset = 0, limit: Limit = 20,
) -> InventoryPage[ObservationRead]:
    run_or_404(db, run_id)
    scope = MonitoringObservation.run_id == run_id
    total = db.scalar(select(func.count()).select_from(MonitoringObservation).where(scope)) or 0
    rows = db.scalars(select(MonitoringObservation).where(scope)
                      .order_by(MonitoringObservation.component_id, MonitoringObservation.advisory_id)
                      .offset(offset).limit(limit))
    return InventoryPage[ObservationRead](total=total, offset=offset, limit=limit, items=[
        ObservationRead(component_id=row.component_id, advisory_id=row.advisory_id,
                        observation=Observation.model_validate(row.observation))
        for row in rows
    ])


def read_alerts(db: Session, rows: list[tuple[MonitoringAlert, Component]]) -> list[AlertRead]:
    evidence_ids = {UUID(key) for alert, _ in rows for key in alert.evidence_ids}
    sources = {
        row.id: AlertEvidence.model_validate(row) for row in db.execute(select(
            Evidence.id, Evidence.source, Evidence.external_id, Evidence.url, Evidence.retrieved_at,
            Evidence.source_timestamp,
        ).where(Evidence.id.in_(evidence_ids)))
    } if evidence_ids else {}
    return [AlertRead(
        id=alert.id, application_id=alert.application_id, run_id=alert.run_id,
        component_id=alert.component_id, advisory_id=alert.advisory_id, event_type=alert.event_type,
        previous_value=alert.previous_value, current_value=alert.current_value, priority=alert.priority,
        explanation=alert.explanation, recommended_action=alert.recommended_action,
        evidence_ids=alert.evidence_ids, created_at=alert.created_at, acknowledged_at=alert.acknowledged_at,
        package_name=component.name, ecosystem=component.ecosystem, installed_version=component.version,
        evidence=[sources[UUID(key)] for key in alert.evidence_ids if UUID(key) in sources],
    ) for alert, component in rows]


@router.get("/applications/{application_id}/monitoring/alerts")
def alert_history(
    application_id: UUID, db: DbSession, offset: Offset = 0, limit: Limit = 20,
) -> InventoryPage[AlertRead]:
    application_or_404(db, application_id)
    scope = MonitoringAlert.application_id == application_id
    total = db.scalar(select(func.count()).select_from(MonitoringAlert).where(scope)) or 0
    query = (select(MonitoringAlert, Component).join(Component, Component.id == MonitoringAlert.component_id)
             .where(scope).order_by(MonitoringAlert.created_at.desc(), MonitoringAlert.id.desc())
             .offset(offset).limit(limit))
    return InventoryPage[AlertRead](
        items=read_alerts(db, [tuple(row) for row in db.execute(query)]), total=total, offset=offset, limit=limit,
    )


@router.post("/monitoring/alerts/{alert_id}/acknowledge")
def acknowledge(alert_id: UUID, db: DbSession) -> AlertRead:
    with db.begin():
        alert = db.scalar(select(MonitoringAlert).where(MonitoringAlert.id == alert_id).with_for_update())
        if alert is None:
            raise HTTPException(404, "Monitoring alert not found.")
        if alert.acknowledged_at is None:
            alert.acknowledged_at = datetime.now(UTC)
        component = db.get(Component, alert.component_id)
        assert component is not None
        return read_alerts(db, [(alert, component)])[0]

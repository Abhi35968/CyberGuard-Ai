import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from threading import BoundedSemaphore
from uuid import UUID

from langsmith import tracing_context
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.investigation import Investigation, InvestigationStep
from app.models.vulnerabilities import Finding
from app.schemas.investigation import Status
from app.services.intelligence.analysis import lock_scan
from app.services.intelligence.enrichment import utc
from app.services.investigation.workflow import MissingCase, State, compile_workflow, load_case

SLOTS = BoundedSemaphore(2)
LEASE = timedelta(minutes=5)
ACTIVE = {"pending", "running"}
INTERRUPTED = "The investigation was interrupted. Start a retry to rebuild the report."
NODES = ("load", "asset", "intelligence", "risk", "remediation", "report", "workflow")
logger = logging.getLogger("uvicorn.error").getChild("investigation")


class StopAttempt(Exception):
    pass


def effective_status(row: Investigation) -> Status:
    if row.status in ACTIVE and utc(row.updated_at) + LEASE <= datetime.now(UTC):
        return "failed"
    return row.status


def locked(db: Session, investigation_id: UUID) -> Investigation | None:
    return db.scalar(select(Investigation).where(Investigation.id == investigation_id).with_for_update())


def add_step(db: Session, row: Investigation, node: str, status: str, result: dict, now: datetime) -> None:
    db.add(InvestigationStep(
        investigation_id=row.id, node=node, position=NODES.index(node),
        status=status, result=result, recorded_at=now,
    ))
    row.updated_at = now


def initial_state(factory: Callable[[], Session], investigation_id: UUID) -> State:
    with factory() as db, db.begin():
        row = locked(db, investigation_id)
        if row is None or row.status != "pending" or effective_status(row) != "pending":
            raise StopAttempt()
        now = datetime.now(UTC)
        row.status = "running"
        row.updated_at = now
        created = utc(row.created_at)
        finding_id = row.finding_key

    with factory() as db, db.begin():
        finding = db.get(Finding, finding_id)
        if finding is None or lock_scan(db, finding.scan_id) is None:
            raise MissingCase()
        db.expire(finding)
        case = load_case(db, finding_id)
        db.expunge_all()

    with factory() as db, db.begin():
        row = locked(db, investigation_id)
        if row is None or effective_status(row) != "running":
            raise StopAttempt()
        add_step(db, row, "load", "completed", {
            "scan_id": str(case.scan.id), "application_id": str(case.application.id),
            "component_id": str(case.component.id), "linked_evidence_count": len(case.evidence),
        }, now)
    return {
        "investigation_id": str(investigation_id), "finding_id": str(finding_id),
        "created_at": created, "updated_at": now, "status": "running",
        "review_decision": None, "errors": [], "case": case,
    }


def persist_update(factory: Callable[[], Session], investigation_id: UUID, node: str, update: dict) -> None:
    with factory() as db, db.begin():
        row = locked(db, investigation_id)
        if row is None or effective_status(row) != "running":
            raise StopAttempt()
        now = datetime.now(UTC)
        if node == "report":
            report = update["report"]
            if not report.recommendations:
                add_step(db, row, "remediation", "skipped", {"reason": "Verified exact-package advisory evidence was unavailable."}, now)
            row.report_json = report.model_dump(mode="json")
            row.status = update["status"]
            row.finished_at = now
            result = {
                "confirmed_fact_count": len(report.confirmed_facts),
                "remediation_count": len(report.recommendations),
                "llm_status": report.llm.status,
            }
        elif node == "remediation":
            result = {"recommendations": [item.model_dump(mode="json") for item in update["options"]]}
        elif node == "risk":
            result = {
                "risk": update["risk"].model_dump(mode="json") if update["risk"] else None,
                "ml": update["ml"].model_dump(mode="json"),
            }
        else:
            result = {node: update[node].model_dump(mode="json")}
        add_step(db, row, node, "completed", result, now)


def run_investigation(investigation_id: UUID, factory: Callable[[], Session]) -> None:
    try:
        state = initial_state(factory, investigation_id)
        graph = compile_workflow(factory, get_settings())
        # Avoid automatic hosted tracing of the internal graph state.
        with tracing_context(enabled=False):
            for step in graph.stream(state, stream_mode="updates"):
                for node, update in step.items():
                    persist_update(factory, investigation_id, node, update)
        logger.info("investigation_finished investigation_id=%s", investigation_id)
    except StopAttempt:
        return
    except Exception as exc:
        reason = (
            "The finding or its inventory records are unavailable."
            if isinstance(exc, MissingCase) else "Investigation execution failed. Start a retry to rebuild the report."
        )
        logger.error("investigation_failed investigation_id=%s error_type=%s", investigation_id, type(exc).__name__)
        try:
            with factory() as db, db.begin():
                row = locked(db, investigation_id)
                if row is not None and row.status in ACTIVE:
                    now = datetime.now(UTC)
                    row.status = "failed"
                    row.error = reason
                    row.finished_at = now
                    add_step(db, row, "workflow", "failed", {"reason": reason}, now)
        except Exception as database_error:
            logger.error("investigation_failure_write_failed investigation_id=%s error_type=%s", investigation_id, type(database_error).__name__)
    finally:
        SLOTS.release()

from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
import logging
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.comparison import ComparisonItem, SbomComparison
from app.models.inventory import Component, DependencyEdge, Scan
from app.schemas.comparison import ComparisonRead, ComparisonSummary, FindingState, RiskTotals
from app.services.comparison_findings import baseline, replacement_states, report_findings
from app.services.comparison_inventory import Inventory, changes
from app.services.intelligence.analysis import collect, lock_scan, persist_vulnerabilities
from app.services.intelligence.enrichment import utc
from app.services.monitoring import materialize
from app.services.risk.policy import POLICY

logger = logging.getLogger("cyberguard.comparisons")
LEASE = timedelta(minutes=10)
ACTIVE = {"pending", "running"}
CHECKED = {"vulnerability_found", "no_vulnerability_found"}


def expired(row: SbomComparison, now: datetime) -> bool:
    return row.status in ACTIVE and utc(row.started_at or row.created_at) + LEASE <= now


def read(row: SbomComparison) -> ComparisonRead:
    data = {
        name: getattr(row, name) for name in ComparisonRead.model_fields if name != "summary"
    }
    data["summary"] = row.summary or None
    if expired(row, datetime.now(UTC)):
        data.update(status="failed", error="The comparison was interrupted. Retry it to create a new attempt.")
    return ComparisonRead.model_validate(data)


def latest_pair(db: Session, original_id: UUID, replacement_id: UUID) -> SbomComparison | None:
    return db.scalar(select(SbomComparison).where(
        SbomComparison.original_scan_id == original_id, SbomComparison.replacement_scan_id == replacement_id,
    ).order_by(SbomComparison.created_at.desc(), SbomComparison.id.desc()).limit(1).with_for_update())


def queue(db: Session, application_id: UUID, original_id: UUID, replacement_id: UUID, retry: UUID | None = None) -> SbomComparison:
    record = SbomComparison(
        application_id=application_id, original_scan_id=original_id, replacement_scan_id=replacement_id,
        retry_of=retry, status="pending", created_at=datetime.now(UTC), policy_version=POLICY.version,
    )
    db.add(record)
    db.flush()
    return record


def load_inventory(db: Session, scan: Scan) -> Inventory:
    components = list(db.scalars(select(Component).where(Component.scan_id == scan.id).order_by(Component.id)))
    edges = list(db.scalars(select(DependencyEdge).where(DependencyEdge.scan_id == scan.id)))
    return Inventory(scan, components, edges)


def totals(states: dict[tuple[UUID, str], FindingState]) -> RiskTotals:
    scores = [state.risk_score for state in states.values() if state.risk_score is not None]
    distribution = Counter(state.risk_priority for state in states.values() if state.risk_priority)
    return RiskTotals(
        findings=len(states), assessed=len(scores),
        priorities={key: distribution[key] for key in ("critical", "high", "medium", "low")},
        highest_score=max(scores) if scores else None, mean_score=round(sum(scores) / len(scores), 2) if scores else None,
    )


def execute(comparison_id: UUID, factory: Callable[[], Session]) -> None:
    try:
        with factory() as db, db.begin():
            row = db.scalar(select(SbomComparison).where(SbomComparison.id == comparison_id).with_for_update())
            if row is None or row.status != "pending" or expired(row, datetime.now(UTC)):
                return
            row.status = "running"
            row.started_at = datetime.now(UTC)
            original_id, replacement_id = row.original_scan_id, row.replacement_scan_id
        with factory() as db, db.begin():
            original_scan = lock_scan(db, original_id)
            replacement_scan = db.get(Scan, replacement_id)
            assert original_scan is not None and replacement_scan is not None
            original = load_inventory(db, original_scan)
            replacement = load_inventory(db, replacement_scan)
            history = baseline(db, original_scan)
            db.expunge_all()

        delta = changes(original, replacement)
        review = {
            advisory: record.modified
            for (component_id, advisory), (record, _) in history.advisories.items()
            if delta.originals[component_id].change == "upgraded"
        }
        candidates = [component for component in replacement.components if not component.is_root]
        analysis = collect(candidates, fresh=True, review=review)
        for item in delta.components:
            if item.original:
                item.original_lookup = history.checked.get(str(item.original.component_id))
            if item.replacement:
                item.replacement_lookup = analysis.statuses.get(item.replacement.component_id)

        with factory() as db, db.begin():
            row = db.scalar(select(SbomComparison).where(SbomComparison.id == comparison_id).with_for_update())
            if row is None or row.status != "running" or expired(row, datetime.now(UTC)):
                return
            current = materialize(db, replacement.scan, analysis)
            outcomes = Counter(analysis.statuses.values())
            full_sources = not analysis.failures and all(current.cves <= values.keys() for values in analysis.sources.values())
            old_eligible = [component for component in original.components if not component.is_root]
            old_complete = history.status == "completed" and all(history.checked.get(str(item.id)) in CHECKED for item in old_eligible)
            complete = (
                old_complete and full_sources and delta.coverage_complete
                and len(current.query_checks) == len(candidates) and bool(candidates)
            )
            findings = replacement_states(analysis, current, delta)
            compared = report_findings(history, findings, delta, analysis, current, complete)
            complete = complete and not any(item.classification == "uncertain" for item in compared)
            warnings = []
            if not old_complete:
                warnings.append("The original analysis lacks complete coverage. Analyze the selected original scan and retry.")
            if not delta.graph_complete:
                warnings.append("Dependency changes and removal verification require sufficient declared graph coverage.")
            if not delta.coverage_complete:
                warnings.append("Some package occurrences or identities could not be paired.")
            if not full_sources or len(current.query_checks) < len(candidates):
                warnings.append("Replacement intelligence is incomplete. Missing source results do not establish clearance.")
            before, after = totals(history.states), totals(findings)
            if before.assessed != before.findings:
                warnings.append("Some original findings have no matching historical risk assessment under this policy.")
            if any(item.classification == "uncertain" for item in compared):
                warnings.append("Some findings require evidence or advisory review.")
            row.summary = ComparisonSummary(
                components=dict(Counter(item.change for item in delta.components)),
                dependencies=dict(Counter(item.change for item in delta.dependencies)),
                findings=dict(Counter(item.classification for item in compared)), graph_complete=delta.graph_complete,
                original_analysis_status=history.status, original_analysis_at=history.at,
                replacement_components_checked=len(current.query_checks), unverified_packages=len(candidates) - len(current.query_checks),
                lookup_outcomes=dict(outcomes), source_failures=analysis.failures, warnings=warnings,
                original_risk=before, replacement_risk=after,
                risk_comparable=complete and before.assessed == before.findings,
                original_upload_hash=original.scan.upload_hash, replacement_upload_hash=replacement.scan.upload_hash,
            ).model_dump(mode="json")
            row.status = "completed" if complete else "partial"
            row.completed_at = datetime.now(UTC)
            persist_vulnerabilities(db, {}, current.evidence)
            for kind, values in (("component", delta.components), ("dependency", delta.dependencies), ("finding", compared)):
                db.add_all(ComparisonItem(
                    comparison_id=comparison_id, kind=kind, position=position,
                    category=item.classification if kind == "finding" else item.change,
                    payload=item.model_dump(mode="json"),
                ) for position, item in enumerate(values))
        logger.info("comparison_finished comparison_id=%s", comparison_id)
    except Exception as exc:
        logger.error("comparison_failed comparison_id=%s error=%s", comparison_id, type(exc).__name__)
        with factory() as db, db.begin():
            row = db.scalar(select(SbomComparison).where(SbomComparison.id == comparison_id).with_for_update())
            if row is not None and row.status in ACTIVE:
                row.status = "failed"
                row.completed_at = datetime.now(UTC)
                row.error = "The comparison could not finish. Retry to create a new attempt."

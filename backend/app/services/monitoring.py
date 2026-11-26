from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import logging
from uuid import UUID

from sqlalchemy import exists, or_, select
from sqlalchemy.orm import Session

from app.models.inventory import Application, Component, Scan
from app.models.monitoring import MonitoringAlert, MonitoringObservation, MonitoringRun, MonitoringSettings
from app.models.vulnerabilities import Evidence, Finding
from app.schemas.monitoring import EventType, Observation, SettingsUpdate
from app.services.intelligence.analysis import (
    AnalysisResult, collect, evidence_row, osv_evidence, persist_vulnerabilities, query_evidence, signals,
)
from app.services.intelligence.enrichment import SourceEvidence, utc
from app.services.intelligence.osv import identifiers, severity_label, verified_fixed_versions
from app.services.package_identity import parse_version
from app.services.risk.assess import ImpactSnapshot, cvss_from_evidence
from app.services.risk.policy import POLICY, RiskInputs, normalize_context, score_risk

logger = logging.getLogger("cyberguard.monitoring")
ACTIVE = ("pending", "running")
LEASE = timedelta(minutes=10)
RETRY_INTERVAL = timedelta(minutes=15)
CVSS_CHANGE = 1.0

ObservationKey = tuple[UUID, str]


class MonitoringConflict(Exception):
    pass


def latest_completed_scan(db: Session, application_id: UUID) -> Scan | None:
    return db.scalar(select(Scan).where(
        Scan.application_id == application_id, Scan.status == "completed",
    ).order_by(Scan.completed_at.desc().nulls_last(), Scan.created_at.desc(), Scan.id.desc()).limit(1))


def locked_application(db: Session, application_id: UUID) -> Application | None:
    return db.scalar(select(Application).where(Application.id == application_id).with_for_update())


def active_run(db: Session, application_id: UUID) -> MonitoringRun | None:
    return db.scalar(select(MonitoringRun).where(
        MonitoringRun.application_id == application_id, MonitoringRun.status.in_(ACTIVE),
    ))


def queued_run(application_id: UUID, settings: MonitoringSettings, now: datetime) -> MonitoringRun:
    return MonitoringRun(
        application_id=application_id, status="pending", created_at=now, risk_threshold=settings.risk_threshold,
    )


def fail_run(run: MonitoringRun, now: datetime, message: str) -> None:
    run.status = "failed"
    run.completed_at = now
    run.lease_until = None
    run.error = message


def configure(db: Session, application_id: UUID, data: SettingsUpdate, now: datetime) -> None:
    if data.enabled and latest_completed_scan(db, application_id) is None:
        raise MonitoringConflict("Upload a completed SBOM before enabling monitoring.")
    settings = db.get(MonitoringSettings, application_id)
    if settings is None:
        settings = MonitoringSettings(application_id=application_id, **SettingsUpdate(enabled=False).model_dump())
        db.add(settings)
    interval_changed = settings.interval_minutes != data.interval_minutes
    if data.enabled and (not settings.enabled or interval_changed):
        settings.next_at = now if not settings.enabled else now + timedelta(minutes=data.interval_minutes)
    if not data.enabled:
        settings.next_at = None
        pending = active_run(db, application_id)
        if pending and pending.status == "pending":
            fail_run(pending, now, "Monitoring was disabled before the worker started this run.")
    for key, value in data.model_dump().items():
        setattr(settings, key, value)


def enqueue(db: Session, application_id: UUID, now: datetime) -> MonitoringRun:
    settings = db.get(MonitoringSettings, application_id)
    if settings is None or not settings.enabled:
        raise MonitoringConflict("Enable monitoring before requesting a run.")
    if latest_completed_scan(db, application_id) is None:
        raise MonitoringConflict("This application has no completed SBOM.")
    run = active_run(db, application_id)
    if run and run.status == "running" and run.lease_until and utc(run.lease_until) <= now:
        fail_run(run, now, "The previous worker lease expired. The attempt ended before results were committed.")
        db.flush()
        run = None
    if run is None:
        run = queued_run(application_id, settings, now)
        db.add(run)
        db.flush()
    return run


@dataclass(frozen=True)
class Job:
    id: UUID
    application_id: UUID
    scan_id: UUID


def claim(db: Session, now: datetime, application_id: UUID | None = None) -> Job | None:
    active = exists().where(MonitoringRun.application_id == Application.id, MonitoringRun.status.in_(ACTIVE))
    ready = exists().where(
        MonitoringRun.application_id == Application.id,
        or_(MonitoringRun.status == "pending",
            (MonitoringRun.status == "running") & (MonitoringRun.lease_until <= now)),
    )
    statement = (
        select(Application).join(MonitoringSettings, MonitoringSettings.application_id == Application.id)
        .where(or_(ready, MonitoringSettings.enabled.is_(True) & (MonitoringSettings.next_at <= now) & ~active))
        .order_by(ready.desc(), MonitoringSettings.next_at, Application.id)
        .with_for_update(of=Application, skip_locked=True).limit(1)
    )
    if application_id is not None:
        statement = statement.where(Application.id == application_id)
    application = db.scalar(statement)
    if application is None:
        return None
    settings = db.get(MonitoringSettings, application.id)
    assert settings is not None
    run = active_run(db, application.id)
    if run and run.status == "running":
        if run.lease_until is None or utc(run.lease_until) > now:
            return None
        fail_run(run, now, "The worker lease expired before results were committed.")
        db.flush()
        run = None
    if not settings.enabled:
        if run:
            fail_run(run, now, "Monitoring was disabled before the worker started this run.")
        return None
    if run is None:
        run = queued_run(application.id, settings, now)
        db.add(run)
    scan = latest_completed_scan(db, application.id)
    if scan is None:
        fail_run(run, now, "No completed SBOM is available for this application.")
        settings.next_at = now + timedelta(minutes=settings.interval_minutes)
        return None
    run.scan_id = scan.id
    run.status = "running"
    run.started_at = now
    run.lease_until = now + LEASE
    run.risk_threshold = settings.risk_threshold
    run.baseline_run_id = db.scalar(select(MonitoringRun.id).where(
        MonitoringRun.application_id == application.id,
        MonitoringRun.scan_id == scan.id, MonitoringRun.status == "completed",
    ).order_by(MonitoringRun.completed_at.desc(), MonitoringRun.id.desc()).limit(1))
    db.flush()
    return Job(run.id, application.id, scan.id)


@dataclass
class Assessment:
    observations: dict[ObservationKey, Observation]
    query_checks: dict[str, str]
    evidence: dict[UUID, dict]
    cves: set[str]


def materialize(db: Session, scan: Scan, analysis: AnalysisResult) -> Assessment:
    rows: dict[UUID, dict] = {}

    def retain(item: SourceEvidence) -> Evidence:
        row = evidence_row(item)
        rows[row["id"]] = row
        return Evidence(**row)

    query_refs = {key: str(retain(query_evidence(key, snap)).id) for key, snap in analysis.query_snapshots.items()}
    checks = {str(cid): query_refs[key] for cid, key in analysis.keys.items() if key in query_refs}
    result: dict[ObservationKey, Observation] = {}
    cves: set[str] = set()
    matching_keys = {key for key in analysis.keys.values() if analysis.matches[key]}
    if not matching_keys:
        return Assessment(result, checks, rows, cves)
    graph = ImpactSnapshot(db, scan, matching_keys)
    application = graph.applications[scan.application_id]
    context = normalize_context(application.criticality, application.environment, application.internet_exposed)
    for component_id, key in sorted(analysis.keys.items()):
        for match in analysis.matches[key]:
            advisory_id = match.advisory.id
            ids = identifiers(match.advisory)
            cves.update(ids["cve"])
            kev, epss, nvd_severity, enrichment = signals(ids["cve"], analysis.sources)
            evidence = [retain(osv_evidence(match)), *(retain(item) for item in enrichment)]
            references = {str(row.id) for row in evidence}
            if match.query is not None:
                references.add(str(retain(query_evidence(key, match.query)).id))
            cvss = cvss_from_evidence(ids["cve"], evidence)
            exact_version = {
                "package_name": key.name, "package_version": key.version, "package_ecosystem": key.ecosystem,
            }
            impact = graph.impact(Finding(scan_id=scan.id, component_id=component_id, match_details=exact_version))
            risk = score_risk(RiskInputs(
                cvss=cvss.score if cvss else None, epss=epss, kev=kev, context=context,
                dependency_depth=impact.local.depth, affected_applications=impact.affected_application_count or None,
            ))
            kev_data = {
                row.external_id: {
                    "listed": row.payload["listed"],
                    "date_added": (row.payload.get("entry") or {}).get("dateAdded"),
                } for row in evidence if row.source == "kev"
            }
            result[component_id, advisory_id] = Observation(
                name=key.name, ecosystem=key.ecosystem, installed_version=key.version, cves=ids["cve"],
                fixed_versions=verified_fixed_versions(key, match), severity=match.severity or nvd_severity,
                cvss=cvss.score if cvss else None, cvss_version=cvss.version if cvss else None,
                cvss_severity=severity_label(cvss.severity) if cvss else None, kev=kev, kev_cves=kev_data,
                epss=epss, epss_date=next((row.payload.get("date") for row in evidence if row.source == "epss"), None)
                if epss is not None else None,
                risk_score=float(risk.value), risk_priority=risk.priority, risk_policy=POLICY.version,
                risk_missing=list(risk.missing), risk_inputs={
                    "context": asdict(context), "dependency_depth": impact.local.depth,
                    "affected_applications": impact.affected_application_count,
                },
                evidence_ids=sorted(references),
            )
    return Assessment(result, checks, rows, cves)


@dataclass(frozen=True)
class Change:
    kind: EventType
    before: object
    after: object
    explanation: str
    action: str


def severity_value(item: Observation) -> dict:
    return {"advisory_severity": item.severity, "cvss_severity": item.cvss_severity,
            "cvss": item.cvss, "cvss_version": item.cvss_version}


def risk_value(item: Observation) -> dict:
    return {"score": item.risk_score, "priority": item.risk_priority, "policy": item.risk_policy,
            "epss": item.epss, "inputs": item.risk_inputs}


def compare(before: Observation, after: Observation, threshold: int) -> list[Change]:
    changes = []
    if before.kev is False and after.kev is True and any(
        value.get("listed") is True and before.kev_cves.get(cve, {}).get("listed") is False
        for cve, value in after.kev_cves.items()
    ):
        changes.append(Change(
            "KEV_ADDED", {"listed": False, "cves": before.kev_cves}, {"listed": True, "cves": after.kev_cves},
            "A linked CVE is now listed in CISA KEV after a prior catalog check confirmed its absence.",
            "Review the CISA entry and reassess the urgency of addressing this dependency.",
        ))
    if (before.fixed_versions is not None and after.fixed_versions is not None and (
        {parse_version(after.ecosystem, version) for version in after.fixed_versions}
        - {parse_version(before.ecosystem, version) for version in before.fixed_versions}
    )):
        changes.append(Change(
            "FIX_AVAILABLE", before.fixed_versions, after.fixed_versions,
            "The advisory now confirms an additional fixed version. The installed version in this SBOM is unchanged.",
            "Evaluate the candidate with the engineering team and verify compatibility before making any change.",
        ))
    severity_changed = any(
        old is not None and new is not None and old != new
        for old, new in ((before.severity, after.severity), (before.cvss_severity, after.cvss_severity))
    )
    score_changed = (before.cvss is not None and after.cvss is not None
                     and before.cvss_version == after.cvss_version
                     and abs(round(after.cvss - before.cvss, 2)) >= CVSS_CHANGE)
    if severity_changed or score_changed:
        changes.append(Change(
            "SEVERITY_CHANGED", severity_value(before), severity_value(after),
            "A severity label changed or a comparable CVSS base score changed by at least one point.",
            "Read the updated advisory and review the application exposure and triage decision.",
        ))
    if (before.risk_policy == after.risk_policy and set(before.risk_missing) == set(after.risk_missing)
            and (before.risk_priority != after.risk_priority
                 or abs(round(after.risk_score - before.risk_score, 2)) >= threshold)):
        changes.append(Change(
            "RISK_CHANGED", risk_value(before), risk_value(after),
            f"The {after.risk_policy} score changed by at least {threshold} points or crossed a priority boundary.",
            "Review the changed intelligence and application inputs before adjusting the triage queue.",
        ))
    return changes


def detect_alerts(
    db: Session, run: MonitoringRun, baseline: MonitoringRun, current: Assessment, now: datetime,
) -> list[MonitoringAlert]:
    previous = {
        (row.component_id, row.advisory_id): Observation.model_validate(row.observation)
        for row in db.scalars(select(MonitoringObservation).where(MonitoringObservation.run_id == baseline.id))
    }
    alerts = []
    seen: set[str] = set()
    for component_id, advisory in sorted(previous.keys() | current.observations.keys()):
        component = str(component_id)
        if component not in baseline.package_checks or component not in current.query_checks:
            continue
        before = previous.get((component_id, advisory))
        after = current.observations.get((component_id, advisory))
        if before is None and after is not None:
            changes = [Change(
                "NEW_VULNERABILITY", {"match": "not_matched"}, {"match": "matched"},
                "OSV now matches this advisory to the exact installed version in the same SBOM.",
                "Inspect the advisory, risk score, and dependency path to decide how to respond.",
            )]
        elif before is not None and after is None:
            changes = [Change(
                "ADVISORY_NO_LONGER_MATCHED", {"affected": True}, {"match": "not_matched"},
                "A complete OSV lookup no longer matches this advisory. The SBOM is unchanged and remediation is unverified.",
                "Check the source for metadata corrections or withdrawal and verify deployment inventory separately.",
            )]
        elif before is not None and after is not None:
            changes = compare(before, after, run.risk_threshold)
        else:
            continue

        for change in changes:
            subject = "application" if change.kind == "KEV_ADDED" else component
            key = sha256(f"{baseline.id}/{subject}/{advisory}/{change.kind}".encode()).hexdigest()
            if key in seen:
                continue
            seen.add(key)
            evidence = {baseline.package_checks[component], current.query_checks[component]}
            if before:
                evidence.update(before.evidence_ids)
            if after:
                evidence.update(after.evidence_ids)
            priority = "high" if change.kind == "KEV_ADDED" else after.risk_priority if after else "low"
            alerts.append(MonitoringAlert(
                application_id=run.application_id, run_id=run.id, component_id=component_id, advisory_id=advisory,
                event_type=change.kind, transition_key=key, previous_value=change.before, current_value=change.after,
                priority=priority, explanation=change.explanation, recommended_action=change.action,
                evidence_ids=sorted(evidence), created_at=now,
            ))
    return alerts


def next_check(settings: MonitoringSettings, run: MonitoringRun, now: datetime) -> None:
    interval = timedelta(minutes=settings.interval_minutes) if run.status == "completed" else RETRY_INTERVAL
    settings.next_at = now + interval if settings.enabled else None


def finalize(db: Session, job: Job, analysis: AnalysisResult, now: datetime) -> str | None:
    if locked_application(db, job.application_id) is None:
        return None
    run = db.get(MonitoringRun, job.id)
    if not run or run.status != "running" or not run.lease_until or utc(run.lease_until) <= now:
        return None
    scan, settings = db.get(Scan, job.scan_id), db.get(MonitoringSettings, job.application_id)
    assert scan is not None and settings is not None
    current = materialize(db, scan, analysis)
    checked = set(analysis.query_snapshots)
    requested = set(analysis.keys.values())
    enrichment_successes = sum(len(entries) for entries in analysis.sources.values())
    enrichment_expected = len(current.cves) * len(analysis.sources)
    run.components_checked = len(current.query_checks)
    run.components_skipped = len(analysis.statuses) - len(analysis.keys)
    run.successful_lookups = len(checked) + enrichment_successes
    run.failed_lookups = len(requested - checked) + enrichment_expected - enrichment_successes
    run.findings_observed = len(current.observations)
    run.source_failures = analysis.failures
    run.package_checks = current.query_checks
    run.completed_at = now
    run.lease_until = None
    warnings = []
    if run.components_skipped:
        warnings.append(f"{run.components_skipped} components lack a supported exact registry identity.")
    if not checked and not current.observations:
        fail_run(run, now, "No supported components could be checked." if requested else "The latest SBOM has no eligible components.")
    elif run.failed_lookups or run.components_skipped or run.source_failures:
        run.status = "partial"
        warnings.append("Coverage is incomplete. The successful baseline and its alerts remain intact.")
    else:
        run.status = "completed"
    persist_vulnerabilities(db, {}, current.evidence)
    db.add_all(MonitoringObservation(
        run_id=run.id, component_id=component_id, advisory_id=advisory,
        observation=value.model_dump(mode="json"),
    ) for (component_id, advisory), value in current.observations.items())
    if run.status == "completed":
        settings.last_successful_at = now
        baseline = db.get(MonitoringRun, run.baseline_run_id) if run.baseline_run_id else None
        if baseline is None:
            warnings.append("Established the first complete monitoring baseline for this SBOM.")
        else:
            alerts = detect_alerts(db, run, baseline, current, now)
            db.add_all(alerts)
            run.changes_detected = len(alerts)
    run.warnings = warnings
    next_check(settings, run, now)
    return run.status


def run_once(factory: Callable[[], Session], application_id: UUID | None = None) -> Job | None:
    with factory() as db, db.begin():
        job = claim(db, datetime.now(UTC), application_id)
    if job is None:
        return None
    logger.info("monitoring_started run_id=%s scan_id=%s", job.id, job.scan_id)
    try:
        with factory() as db:
            components = list(db.scalars(select(Component).where(
                Component.scan_id == job.scan_id, Component.is_root.is_(False),
            )))
            db.expunge_all()
        analysis = collect(components, fresh=True)
        with factory() as db, db.begin():
            status = finalize(db, job, analysis, datetime.now(UTC))
        logger.info("monitoring_finished run_id=%s status=%s", job.id, status)
    except Exception as exc:
        logger.error("monitoring_failed run_id=%s error=%s", job.id, type(exc).__name__)
        with factory() as db, db.begin():
            if locked_application(db, job.application_id) is not None:
                run, settings = db.get(MonitoringRun, job.id), db.get(MonitoringSettings, job.application_id)
                if run and settings and run.status == "running":
                    now = datetime.now(UTC)
                    fail_run(run, now, "The worker could not finish this assessment. Check the worker log and retry.")
                    next_check(settings, run, now)
    return job

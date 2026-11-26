from collections import defaultdict
from dataclasses import asdict
from datetime import UTC, datetime
from itertools import batched
from uuid import UUID, uuid4

from sqlalchemy import func, select, tuple_
from sqlalchemy.orm import Session

from app.models.inventory import Application, Component, DependencyEdge, Scan
from app.models.risk import DependencyImpact, RiskAssessment, RiskFactor
from app.models.vulnerabilities import Evidence, Finding, FindingEvidence
from app.schemas.risk import AffectedApplication, ContextRead, CvssRead, ImpactRead, TraceRead
from app.services.intelligence.enrichment import utc
from app.services.package_identity import PackageKey, component_identity
from app.services.risk.impact import InventoryGraph, Trace
from app.services.risk.policy import POLICY, RiskInputs, RiskPolicy, normalize_context, number, score_risk


def cvss_from_evidence(cves: list[str], evidence: list[Evidence]) -> CvssRead | None:
    if len(cves) != 1:
        return None
    rows = sorted(
        (row for row in evidence if row.source == "nvd" and row.external_id == cves[0]),
        key=lambda row: (utc(row.retrieved_at), row.id), reverse=True,
    )
    # Phase 4 orders NVD metrics by CVSS version and prefers Primary within each version.
    for row in rows:
        for metric in row.payload.get("cvss", []):
            data = metric.get("cvssData", {})
            score = number(data.get("baseScore"), 10)
            if score is not None and data.get("version") and data.get("vectorString"):
                return CvssRead(
                    score=score, version=data["version"], vector=data["vectorString"],
                    severity=data.get("baseSeverity") or metric.get("baseSeverity"),
                    cve=row.external_id, evidence_id=row.id,
                )
    return None


def package_key(finding: Finding) -> PackageKey:
    details = finding.match_details
    return PackageKey(details["package_name"], details["package_version"], details["package_ecosystem"])


def trace_read(trace: Trace) -> TraceRead:
    return TraceRead.model_validate(asdict(trace))


def trace_order(candidate: tuple[Component, Trace]) -> tuple:
    component, trace = candidate
    return (
        trace.observed_depth is None, trace.observed_depth or 0,
        component.bom_ref or "", component.id,
    )


class ImpactSnapshot:
    def __init__(self, db: Session, local: Scan, keys: set[PackageKey]) -> None:
        self.db = db
        self.local = local
        self.graphs: dict[UUID, InventoryGraph] = {}
        self.applications = {app.id: app for app in db.scalars(select(Application))}
        positions = select(
            Scan.id.label("scan_id"), Scan.application_id,
            func.row_number().over(
                partition_by=Scan.application_id, order_by=(Scan.created_at.desc(), Scan.id.desc())
            ).label("position"),
        ).where(Scan.status == "completed", Scan.application_id != local.application_id).subquery()
        self.scans = {
            scan.id: scan for scan in db.scalars(
                select(Scan).join(positions, Scan.id == positions.c.scan_id).where(positions.c.position == 1)
            )
        }
        self.scans[local.id] = local
        self.occurrences: dict[PackageKey, dict[UUID, list[Component]]] = defaultdict(lambda: defaultdict(list))
        # Include older PyPI inventory whose displayed names predate normalization.
        for batch in batched(sorted(keys), 150):
            candidate_tuples = [(key.ecosystem.lower(), key.name, key.version) for key in batch]
            pypi_versions = {key.version for key in batch if key.ecosystem == "PyPI"}
            candidates = tuple_(Component.ecosystem, Component.name, Component.version).in_(candidate_tuples)
            if pypi_versions:
                candidates |= (
                    (Component.ecosystem == "pypi") & Component.original_name.is_(None)
                    & Component.version.in_(pypi_versions)
                )
            for scan_ids in batched(self.scans, 500):
                query = select(Component).where(
                    Component.is_root.is_(False), Component.scan_id.in_(scan_ids),
                    candidates,
                )
                for component in db.scalars(query):
                    identity, _ = component_identity(component)
                    if identity in keys:
                        self.occurrences[identity][component.scan_id].append(component)
        self.metrics: dict[tuple[UUID, UUID], Trace] = {}
        self.shared: dict[PackageKey, list[AffectedApplication]] = {}

    def trace(self, scan_id: UUID, component_id: UUID) -> Trace:
        key = (scan_id, component_id)
        if key not in self.metrics:
            if scan_id not in self.graphs:
                components = list(self.db.scalars(select(Component).where(Component.scan_id == scan_id)))
                edges = list(self.db.scalars(select(DependencyEdge).where(DependencyEdge.scan_id == scan_id)))
                self.graphs[scan_id] = InventoryGraph(self.scans[scan_id], components, edges)
            self.metrics[key] = self.graphs[scan_id].trace(component_id)
        return self.metrics[key]

    def impact(self, finding: Finding) -> ImpactRead:
        key = package_key(finding)
        local = trace_read(self.trace(finding.scan_id, finding.component_id))
        if key not in self.shared:
            results = []
            for scan_id, components in self.occurrences[key].items():
                application = self.applications[self.scans[scan_id].application_id]
                _, trace = min(((item, self.trace(scan_id, item.id)) for item in components), key=trace_order)
                results.append(AffectedApplication(
                    application_id=application.id, application_name=application.name, scan_id=scan_id,
                    occurrences=len(components), path=trace_read(trace),
                ))
            self.shared[key] = sorted(results, key=lambda item: (item.application_name.casefold(), item.application_id))
        applications = self.shared[key]
        return ImpactRead(
            local=local, affected_application_count=len(applications), shared=len(applications) > 1,
            applications=applications,
        )


def prioritize(
    db: Session, scan: Scan, policy: RiskPolicy = POLICY, *, retained_findings: bool = False,
) -> int:
    findings = list(db.scalars(select(Finding).where(Finding.scan_id == scan.id).order_by(Finding.id)))
    if not findings:
        return 0
    graph = ImpactSnapshot(db, scan, {package_key(finding) for finding in findings})
    application = graph.applications[scan.application_id]
    context = normalize_context(application.criticality, application.environment, application.internet_exposed)
    context_read = ContextRead(
        application_id=application.id, application_name=application.name, **asdict(context),
    )
    by_finding: dict[UUID, list[Evidence]] = defaultdict(list)
    query = (
        select(FindingEvidence.finding_id, Evidence)
        .join(Evidence, Evidence.id == FindingEvidence.evidence_id)
        .join(Finding, Finding.id == FindingEvidence.finding_id)
        .where(Finding.scan_id == scan.id)
        .order_by(FindingEvidence.finding_id, Evidence.source, Evidence.external_id, Evidence.id)
    )
    for finding_id, evidence in db.execute(query):
        by_finding[finding_id].append(evidence)
    now = datetime.now(UTC)
    assessments, factors, impacts = [], [], []
    for finding in findings:
        details, evidence = finding.match_details, by_finding[finding.id]
        impact = graph.impact(finding)
        cves = details["identifiers"].get("cve", [])
        cvss = cvss_from_evidence(cves, evidence)
        epss = number(details.get("epss"), 1)
        kev = details.get("kev")
        kev = kev if isinstance(kev, bool) else None
        result = score_risk(RiskInputs(
            cvss=cvss.score if cvss else None, epss=epss, kev=kev, context=context,
            dependency_depth=impact.local.depth,
            affected_applications=impact.affected_application_count or None,
        ), policy)
        stale = sorted({row.source for row in evidence if utc(row.expires_at) <= now and row.source in {"nvd", "epss", "kev"}})
        previously_confirmed = retained_findings or finding.match_status == "previously_confirmed"
        explanation = result.explanation
        if previously_confirmed:
            explanation += " This finding uses a previous OSV confirmation."
        if stale:
            explanation += " The assessment includes expired source observations from " + ", ".join(stale) + "."
        assessment_id = uuid4()
        snapshot = {
            "vulnerability_id": finding.vulnerability_id, "identifiers": details["identifiers"],
            "package_name": details["package_name"], "package_version": details["package_version"],
            "advisory_severity": finding.severity,
            "source_listed_fix": bool(details.get("fixed_versions")),
        }
        assessments.append(RiskAssessment(
            id=assessment_id, finding_id=finding.id, finding_key=finding.id, scan_id=scan.id,
            finding_detected_at=finding.detected_at, scored_at=now, policy_version=policy.version,
            policy_json=policy.snapshot(), score=result.value, priority=result.priority,
            explanation=explanation, missing=list(result.missing), finding_snapshot=snapshot,
            inputs={
                "context": context_read.model_dump(mode="json"),
                "cvss": cvss.model_dump(mode="json") if cvss else None,
                "epss": epss, "kev": kev, "previously_confirmed": previously_confirmed,
                "stale_evidence_sources": stale,
                "affected_application_ids": [str(app.application_id) for app in impact.applications],
            },
        ))
        impacts.append(DependencyImpact(assessment_id=assessment_id, snapshot=impact.model_dump(mode="json")))
        sources = {"epss": "epss", "kev": "kev", "kev_floor": "kev"}
        for position, factor in enumerate(result.factors):
            ids = []
            if not factor.missing and factor.key == "cvss" and cvss:
                ids = [str(cvss.evidence_id)]
            elif not factor.missing and factor.key in sources:
                ids = [str(row.id) for row in evidence if row.source == sources[factor.key] and row.external_id in cves]
            factors.append(RiskFactor(
                assessment_id=assessment_id, key=factor.key, position=position, value=factor.value,
                normalized=factor.normalized, weight=factor.weight, points=factor.points,
                missing=factor.missing, reason=factor.reason, evidence_ids=ids,
            ))
    db.add_all(assessments)
    db.flush()
    db.add_all([*impacts, *factors])
    db.flush()
    return len(assessments)

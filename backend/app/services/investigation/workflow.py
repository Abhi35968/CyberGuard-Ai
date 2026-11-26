from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TypedDict
from uuid import UUID

from langgraph.graph import END, START, StateGraph
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.ml.report import get_model_info
from app.models.inventory import Application, Component, Scan
from app.models.risk import RiskAssessment, RiskFactor
from app.models.vulnerabilities import Evidence, Finding, FindingEvidence, VulnerabilityAnalysis
from app.schemas.investigation import (
    AssetRead, Claim, EvidenceReference, IntelligenceRead, InvestigationReport, LlmRead,
    ModelRead, Option, RiskRead,
)
from app.schemas.risk import ContextRead, FactorRead
from app.services.intelligence.analysis import read_summary
from app.services.intelligence.enrichment import utc
from app.services.intelligence.http import Snapshot, SourceError
from app.services.intelligence.osv import Match, OSVRecord, identifiers, match_record, verified_fixed_versions
from app.services.investigation.provider import synthesize
from app.services.package_identity import PackageKey, component_identity, parse_version
from app.services.risk.assess import ImpactSnapshot, cvss_from_evidence, package_key
from app.services.risk.policy import normalize_context, number


@dataclass(frozen=True)
class Case:
    finding: Finding
    scan: Scan
    application: Application
    component: Component
    evidence: list[Evidence]
    assessment: RiskAssessment | None
    factors: list[RiskFactor]
    match_status: str


class State(TypedDict, total=False):
    investigation_id: str
    finding_id: str
    created_at: datetime
    updated_at: datetime
    status: str
    review_decision: str | None
    errors: list[str]
    case: Case
    asset: AssetRead
    intelligence: IntelligenceRead
    risk: RiskRead | None
    ml: ModelRead
    references: list[EvidenceReference]
    options: list[Option]
    warnings: list[str]
    report: InvestigationReport


class MissingCase(Exception):
    pass


def load_case(db: Session, finding_id: UUID) -> Case:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise MissingCase()
    scan = db.get(Scan, finding.scan_id)
    component = db.get(Component, finding.component_id)
    application = db.get(Application, scan.application_id) if scan else None
    if scan is None or component is None or application is None or component.scan_id != scan.id:
        raise MissingCase()

    evidence = list(db.scalars(
        select(Evidence).join(FindingEvidence, FindingEvidence.evidence_id == Evidence.id)
        .where(FindingEvidence.finding_id == finding.id).order_by(Evidence.source, Evidence.external_id, Evidence.id)
    ))
    assessment = db.scalar(select(RiskAssessment).where(
        RiskAssessment.finding_id == finding.id,
        RiskAssessment.finding_detected_at == finding.detected_at,
    ).order_by(RiskAssessment.scored_at.desc(), RiskAssessment.id.desc()).limit(1))
    factors = list(db.scalars(select(RiskFactor).where(
        RiskFactor.assessment_id == assessment.id,
    ).order_by(RiskFactor.position))) if assessment else []
    analysis_status = read_summary(scan.id, db.get(VulnerabilityAnalysis, scan.id)).status
    match_status = (
        "previously_confirmed" if analysis_status in {"failed", "unavailable", "running"}
        else finding.match_status
    )
    return Case(finding, scan, application, component, evidence, assessment, factors, match_status)


def source_ref(row: Evidence) -> str:
    return f"evidence:{row.id}"


def stored_reference(row: Evidence, now: datetime) -> EvidenceReference:
    fields = {
        "osv": ("summary", "published", "modified", "withdrawn", "aliases", "references", "affected"),
        "osv_query": ("ecosystem", "name", "version", "advisories"),
        "kev": ("listed", "entry", "catalog_released"),
        "epss": ("epss", "percentile", "date"),
        "nvd": ("published", "modified", "severity", "cvss", "cwes", "references"),
    }.get(row.source, ())
    fragment = {name: row.payload[name] for name in fields if name in row.payload}
    return EvidenceReference(
        id=source_ref(row), source=row.source, source_url=row.url, record_id=row.external_id,
        retrieved_at=utc(row.retrieved_at), source_timestamp=utc(row.source_timestamp) if row.source_timestamp else None,
        stale=utc(row.expires_at) <= now, data=fragment,
    )


def internal_reference(kind: str, record_id, url: str, recorded: datetime, now: datetime, data: dict) -> EvidenceReference:
    return EvidenceReference(
        id=f"{kind}:{record_id}", source=kind, source_url=url, record_id=str(record_id),
        retrieved_at=now, source_timestamp=utc(recorded), data=data,
    )


def asset_node(state: State, factory: Callable[[], Session]) -> dict:
    case = state["case"]
    app, scan, finding, component = case.application, case.scan, case.finding, case.component
    now = datetime.now(UTC)
    with factory() as db:
        snapshot = ImpactSnapshot(db, scan, {package_key(finding)})
        impact = snapshot.impact(finding)
        refs = [
            internal_reference(
                "scan", row.id, f"/api/v1/scans/{row.id}", row.created_at, now,
                {
                    "upload_hash": row.upload_hash, "root_bom_ref": row.sbom_metadata.get("root_bom_ref"),
                    "application_id": str(row.application_id),
                    "dependencies_url": f"/api/v1/scans/{row.id}/dependencies",
                },
            )
            for row in sorted(snapshot.scans.values(), key=lambda item: item.id)
            if row.id == scan.id or any(application.scan_id == row.id for application in impact.applications)
        ]
    context = normalize_context(app.criticality, app.environment, app.internet_exposed)
    application = ContextRead(
        application_id=app.id, application_name=app.name, criticality=context.criticality,
        environment=context.environment, internet_exposed=context.internet_exposed,
    )
    refs.append(internal_reference(
        "application", app.id, f"/api/v1/applications/{app.id}", app.created_at, now,
        application.model_dump(mode="json"),
    ))
    asset = AssetRead(
        context=application, scan_id=scan.id, component_id=component.id,
        package_name=package_key(finding).name, package_version=package_key(finding).version,
        package_ecosystem=package_key(finding).ecosystem, purl=component.purl,
        impact=impact, reference_ids=[ref.id for ref in refs],
    )
    warnings = [
        "Dependency paths establish declared inventory relationships. Runtime reachability remains unknown.",
    ]
    if not impact.local.graph_complete or impact.local.relationship == "unknown":
        warnings.append("The SBOM does not establish complete dependency relationships for this component.")
    if impact.local.cyclic_path_region:
        warnings.append("A cycle affects this path region. Exact path count is unavailable.")
    return {"asset": asset, "references": refs, "warnings": warnings}


def confirmed_match(key: PackageKey, row: Evidence, expected_id: str) -> Match | None:
    try:
        record = OSVRecord.model_validate(row.payload)
        if record.id != expected_id or row.external_id != expected_id:
            return None
        return match_record(key, record, Snapshot(row.payload, utc(row.retrieved_at), utc(row.expires_at)))
    except (ValidationError, SourceError, ValueError):
        pass
    return None


def exact_osv(case: Case) -> tuple[Match | None, Evidence | None, list[str]]:
    key, _ = component_identity(case.component)
    if key != package_key(case.finding):
        return None, None, []
    records = sorted(
        (row for row in case.evidence if row.source == "osv" and row.external_id == case.finding.vulnerability_id),
        key=lambda row: (utc(row.retrieved_at), row.id), reverse=True,
    )
    if not records:
        return None, None, []
    row = records[0]
    match = confirmed_match(key, row, case.finding.vulnerability_id)
    if match is None:
        return None, None, []
    stored = set(case.finding.match_details.get("fixed_versions", []))
    accepted = [version for version in verified_fixed_versions(key, match) or [] if version in stored]
    return match, row, accepted


def intelligence_node(state: State) -> dict:
    case = state["case"]
    details = case.finding.match_details
    match, matched_source, fixes = exact_osv(case)
    sources = [row for row in case.evidence if row.source in {"osv", "osv_query", "nvd", "kev", "epss"}]
    now = datetime.now(UTC)
    references = [stored_reference(row, now) for row in sources]
    caseload_ids = details["identifiers"]
    advisory_ids = identifiers(match.advisory) if match else None
    cves = caseload_ids.get("cve", [])
    alias_conflict = advisory_ids is not None and set(cves) != set(advisory_ids["cve"])
    if alias_conflict:
        cves = []
    cvss = cvss_from_evidence(cves, sources)
    epss = number(details.get("epss"), 1)
    epss_rows = [row for row in sources if row.source == "epss" and row.external_id in cves]
    if epss is not None and (
        len(cves) != 1 or not epss_rows or {number(row.payload.get("epss"), 1) for row in epss_rows} != {epss}
    ):
        epss = None
    kev_rows = [row for row in sources if row.source == "kev" and row.external_id in cves]
    kev_values = {row.payload.get("listed") for row in kev_rows if isinstance(row.payload.get("listed"), bool)}
    kev = details.get("kev")
    if kev is True:
        if True not in kev_values or any(
            {row.payload.get("listed") for row in kev_rows if row.external_id == cve and isinstance(row.payload.get("listed"), bool)}
            == {False, True} for cve in cves
        ):
            kev = None
    elif kev is False:
        if not cves or kev_values != {False} or set(cves) != {row.external_id for row in kev_rows if row.payload.get("listed") is False}:
            kev = None
    else:
        kev = None

    warnings = []
    if match is None:
        warnings.append("The linked OSV record does not independently establish an active match for this exact component.")
    if alias_conflict:
        warnings.append("The stored finding and linked advisory disagree on CVE aliases. CVE enrichment is unverified.")
    if case.match_status == "previously_confirmed":
        warnings.append("The finding carries a previous OSV confirmation. Current applicability requires an evidence refresh.")
    if not fixes:
        warnings.append("No fixed version could be verified from the linked exact-package advisory.")
    for signal, value in (("numeric CVSS", cvss), ("EPSS", epss), ("KEV status", kev)):
        if value is None:
            warnings.append(f"{signal} is unavailable, ambiguous, or unsupported by linked evidence.")
    if cvss and cvss.severity and case.finding.severity and cvss.severity.casefold() != case.finding.severity.casefold():
        warnings.append("The stored advisory and NVD show different severity labels. Both source values are retained.")
    stale = sorted({ref.source for ref in references if ref.stale})
    if stale:
        warnings.append("Evidence past its refresh window: " + ", ".join(stale) + ".")

    intelligence = IntelligenceRead(
        vulnerability_id=case.finding.vulnerability_id, identifiers=details["identifiers"],
        advisory_summary=match.advisory.summary[:1000] if match and match.advisory.summary else None,
        match_status=case.match_status, advisory_severity=case.finding.severity,
        cvss=cvss, epss=epss, kev=kev, affected_ranges=match.ranges if match else [],
        source_fixed_versions=details.get("fixed_versions", []), verified_fixed_versions=fixes,
        verified_advisory=matched_source is not None,
        advisory_reference_id=source_ref(matched_source) if matched_source else None,
        epss_reference_ids=[source_ref(row) for row in epss_rows] if epss is not None else [],
        reference_ids=[ref.id for ref in references],
        warnings=warnings,
    )
    return {
        "intelligence": intelligence, "references": [*state["references"], *references],
        "warnings": [*state["warnings"], *warnings],
    }


def risk_node(state: State) -> dict:
    case = state["case"]
    info = get_model_info()
    ml = ModelRead(available=info.available, version=info.version, status=info.status)
    warnings = list(state["warnings"])
    score = case.assessment
    if score is None:
        warnings.append("A current deterministic risk assessment is unavailable. Run Prioritize findings to add one.")
        return {"risk": None, "ml": ml, "warnings": warnings}

    ref = internal_reference(
        "risk_assessment", score.id, f"/api/v1/findings/{case.finding.id}/risk-assessment",
        score.scored_at, datetime.now(UTC),
        {"score": float(score.score), "priority": score.priority, "policy_version": score.policy_version},
    )
    allocated = set(ref.id for ref in state["references"])
    factors = []
    for factor in case.factors:
        value = FactorRead.model_validate(factor)
        factors.append(value.model_copy(update={
            "evidence_ids": [key for key in value.evidence_ids if f"evidence:{key}" in allocated]
        }))
    risk = RiskRead(
        assessment_id=score.id, score=float(score.score), priority=score.priority, policy_version=score.policy_version,
        explanation=score.explanation, scored_at=utc(score.scored_at), factors=factors, missing=score.missing,
        stale_evidence_sources=score.inputs.get("stale_evidence_sources", []), reference_id=ref.id,
    )
    return {"risk": risk, "ml": ml, "references": [*state["references"], ref], "warnings": warnings}


def related_advisories(
    db: Session, case: Case, key: PackageKey, versions: list[str],
) -> dict[str, list[Evidence]]:
    observations = list(db.execute(
        select(Finding.vulnerability_id, Evidence).select_from(Finding)
        .join(FindingEvidence, FindingEvidence.finding_id == Finding.id)
        .join(Evidence, Evidence.id == FindingEvidence.evidence_id)
        .where(Finding.component_id == case.component.id, Finding.id != case.finding.id, Evidence.source == "osv")
        .order_by(Finding.vulnerability_id, Evidence.retrieved_at.desc(), Evidence.id)
    ))
    newest: dict[str, Evidence] = {}
    for advisory, source in observations:
        newest.setdefault(advisory, source)
    return {
        version: [
            source for advisory, source in newest.items()
            if confirmed_match(PackageKey(key.name, version, key.ecosystem), source, advisory)
        ]
        for version in versions
    }


def remediation_node(state: State, factory: Callable[[], Session]) -> dict:
    asset, intel = state["asset"], state["intelligence"]
    assert intel.advisory_reference_id is not None
    local_ids = [f"scan:{asset.scan_id}", intel.advisory_reference_id]
    references = {ref.id: ref for ref in state["references"]}
    subject = {
        "package_ecosystem": asset.package_ecosystem,
        "installed_version": asset.package_version,
        "advisory_id": intel.vulnerability_id,
    }
    options = []
    if intel.verified_fixed_versions:
        installed = parse_version(asset.package_ecosystem, asset.package_version)
        versions = intel.verified_fixed_versions[:5]
        with factory() as db:
            overlaps = related_advisories(db, state["case"], package_key(state["case"].finding), versions)
        for index, version in enumerate(versions, start=1):
            target = parse_version(asset.package_ecosystem, version)
            validation = [
                "Check the declared package or parent dependency constraints and regenerate the lockfile in a review branch.",
                "Run the build, automated tests, and dependency scan against the resolved dependency tree.",
                "Confirm the resulting inventory is clear of this advisory and review other advisories for the chosen release.",
            ]
            if asset.package_ecosystem == "PyPI":
                validation.insert(0, "Check Requires-Python, project constraints, and release notes before choosing the upgrade.")
            elif target.major != installed.major or (installed.major == 0 and target.minor != installed.minor):
                validation.insert(0, "Review breaking changes. The version crosses a major or pre-1.0 minor line.")
            if asset.impact.local.relationship == "transitive":
                validation.insert(0, "Identify the parent dependency that selects this package before choosing the change.")
            other = overlaps[version]
            if other:
                validation.insert(0, "This version is affected by other stored advisories. Evaluate a candidate covering those records as well.")
                for source in other:
                    references[source_ref(source)] = stored_reference(source, datetime.now(UTC))
            options.append(Option(
                id=f"upgrade_{index}", action="upgrade", title=f"Evaluate upgrade to {version} for this advisory",
                target_version=version, verification="advisory_fixed",
                evidence_ids=[*local_ids, *(source_ref(source) for source in other)],
                related_advisories=[source.external_id for source in other],
                validation_steps=validation,
                **subject,
            ))
    options.extend((
        Option(
            id="remove", action="remove_if_unused", title="Consider removing the dependency if engineering verifies it is unused",
            verification="requires_engineering_validation", evidence_ids=local_ids,
            validation_steps=["Confirm dependency ownership and usage, then run representative tests and rescan the inventory."],
            **subject,
        ),
        Option(
            id="replace", action="evaluate_replacement", title="Evaluate replacement if a suitable upgrade is unavailable",
            verification="requires_engineering_validation", evidence_ids=local_ids,
            validation_steps=["Review candidate functionality, licenses, maintenance, and migration cost before proposing a replacement."],
            **subject,
        ),
    ))
    return {"options": options, "references": list(references.values())}


def compose(state: State, settings: Settings) -> dict:
    asset, intel, risk = state["asset"], state["intelligence"], state.get("risk")
    options = state.get("options", [])
    refs = {ref.id: ref for ref in state["references"]}
    scan_ref = f"scan:{asset.scan_id}"
    facts: list[Claim] = []
    interpretations: list[Claim] = []
    if intel.verified_advisory:
        prefix = "The stored match previously confirmed" if intel.match_status == "previously_confirmed" else "The linked advisory matches"
        assert intel.advisory_reference_id is not None
        facts.append(Claim(
            id="advisory_match", text=f"{prefix} {asset.package_name}@{asset.package_version} against {intel.vulnerability_id}.",
            evidence_ids=[scan_ref, intel.advisory_reference_id],
        ))
    facts.append(Claim(
        id="application_context", text=f"Application context is recorded for {asset.context.application_name}.",
        evidence_ids=[f"application:{asset.context.application_id}"],
    ))
    if asset.impact.local.shortest_path:
        facts.append(Claim(
            id="path", text=f"The SBOM records a dependency route of {asset.impact.local.observed_depth} edge(s).",
            evidence_ids=[scan_ref],
        ))
    if asset.impact.affected_application_count > 1:
        facts.append(Claim(
            id="shared_inventory", text=f"The exact package version appears in {asset.impact.affected_application_count} application inventories.",
            evidence_ids=[f"scan:{item.scan_id}" for item in asset.impact.applications],
        ))
    if intel.cvss:
        facts.append(Claim(id="cvss", text=f"NVD records a CVSS base score of {intel.cvss.score:g}.",
                           evidence_ids=[f"evidence:{intel.cvss.evidence_id}"]))
    if intel.epss is not None:
        facts.append(Claim(id="epss", text=f"FIRST records an EPSS probability of {intel.epss:.4%}.",
                           evidence_ids=intel.epss_reference_ids))
    if intel.kev is not None:
        kev_ids = [
            ref.id for ref in refs.values() if ref.source == "kev"
            and ref.record_id in intel.identifiers.get("cve", [])
            and (intel.kev is False or ref.data.get("listed") is True)
        ]
        facts.append(Claim(
            id="kev", text="A linked CVE is listed in CISA KEV." if intel.kev else "The linked CVEs are absent from the retrieved CISA KEV catalog.",
            evidence_ids=kev_ids,
        ))
        if intel.kev:
            interpretations.append(Claim(
                id="expedite_kev_review", text="Expedite human triage based on documented KEV listing.", evidence_ids=kev_ids,
            ))
    if risk:
        facts.append(Claim(
            id="deterministic_risk", text=f"The stored {risk.policy_version} assessment is {risk.score:.2f} out of 100 ({risk.priority}).",
            evidence_ids=[risk.reference_id],
        ))
        interpretations.append(Claim(
            id="use_stored_priority", text="Use the recorded organizational assessment and factor contributions to guide review.", evidence_ids=[risk.reference_id],
        ))
    if asset.impact.local.relationship == "transitive":
        interpretations.append(Claim(
            id="check_dependency_owner", text="Review the parent dependency and its ownership before selecting an upgrade.", evidence_ids=[scan_ref],
        ))
    if options:
        assert intel.advisory_reference_id is not None
        interpretations.append(Claim(
            id="validate_in_engineering", text="Validate resolution and compatibility in engineering review before scheduling any change.",
            evidence_ids=[scan_ref, intel.advisory_reference_id],
        ))
    if not interpretations:
        interpretations.append(Claim(
            id="refresh_dependency_context", text="Review inventory coverage and refresh the supporting evidence before choosing a change.", evidence_ids=[scan_ref],
        ))

    interpretations, llm = synthesize(interpretations, settings) if options else (
        interpretations, LlmRead(status="skipped", detail="Hosted synthesis was skipped because the advisory evidence did not support a remediation plan.")
    )
    supports: dict[str, list[str]] = {key: [] for key in refs}
    for claim in [*facts, *interpretations, *options]:
        for reference in claim.evidence_ids:
            if reference not in supports:
                raise ValueError("Unlinked investigation evidence.")
            supports[reference].append(claim.id)
    confirmed = [ref.model_copy(update={"supports": supports[ref.id]}) for ref in refs.values()]
    next_steps = (
        ["Review the evidence and proposed options.", "Assign an engineering owner to validate dependency resolution, compatibility, and test coverage."]
        if options else ["Refresh the stored advisory evidence and verify the exact package identity before planning a change."]
    )
    if risk is None:
        next_steps.append("Create a current deterministic risk assessment for this finding.")
    now = datetime.now(UTC)
    report = InvestigationReport(
        asset=asset, intelligence=intel, risk=risk, ml=state["ml"], confirmed_facts=facts,
        interpretations=interpretations, recommendations=options, warnings=state["warnings"],
        next_steps=next_steps, evidence=confirmed, llm=llm, generated_at=now,
    )
    return {"report": report, "status": "awaiting_review" if options else "completed", "updated_at": now}


def compile_workflow(factory: Callable[[], Session], settings: Settings):
    workflow = StateGraph(State)
    workflow.add_node("asset", lambda state: asset_node(state, factory))
    workflow.add_node("intelligence", intelligence_node)
    workflow.add_node("risk", risk_node)
    workflow.add_node("remediation", lambda state: remediation_node(state, factory))
    workflow.add_node("report", lambda state: compose(state, settings))
    workflow.add_edge(START, "asset")
    workflow.add_edge("asset", "intelligence")
    workflow.add_edge("intelligence", "risk")
    workflow.add_conditional_edges("risk", lambda state: (
        "remediation" if state["intelligence"].verified_advisory else "report"
    ), {"remediation": "remediation", "report": "report"})
    workflow.add_edge("remediation", "report")
    workflow.add_edge("report", END)
    return workflow.compile()

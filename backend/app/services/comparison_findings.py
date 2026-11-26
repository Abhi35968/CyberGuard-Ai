from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
import json
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.inventory import Scan
from app.models.risk import RiskAssessment
from app.models.vulnerabilities import Evidence, Finding, FindingEvidence, VulnerabilityAnalysis
from app.schemas.comparison import AlertEvidence, FindingComparison, FindingState, PackageState
from app.services.comparison_inventory import InventoryDelta
from app.services.intelligence.analysis import AnalysisResult, evidence_row, osv_evidence, read_summary
from app.services.intelligence.enrichment import utc
from app.services.intelligence.http import Snapshot
from app.services.intelligence.osv import (
    OSV_API, Match, OSVRecord, explicit_version, identifiers, intervals, same_package, verified_fixed_versions,
)
from app.services.intelligence.enrichment import SourceEvidence
from app.services.monitoring import Assessment
from app.services.package_identity import PackageKey, parse_version
from app.services.risk.assess import cvss_from_evidence, trace_read
from app.services.risk.policy import POLICY

Key = tuple[UUID, str]


@dataclass
class Historical:
    status: str
    checked: dict[str, str]
    at: datetime | None
    states: dict[Key, FindingState]
    advisories: dict[Key, tuple[OSVRecord, Snapshot]]
    evidence: dict[UUID, AlertEvidence]


def baseline(db: Session, scan: Scan) -> Historical:
    analysis = db.get(VulnerabilityAnalysis, scan.id)
    summary = read_summary(scan.id, analysis)
    result = Historical(summary.status, analysis.component_statuses if analysis else {}, summary.analysis_timestamp, {}, {}, {})
    findings = list(db.scalars(select(Finding).where(Finding.scan_id == scan.id)))
    by_finding: dict[UUID, list[Evidence]] = defaultdict(list)
    rows = db.execute(select(FindingEvidence.finding_id, Evidence).join(Evidence, Evidence.id == FindingEvidence.evidence_id)
                      .join(Finding, Finding.id == FindingEvidence.finding_id).where(Finding.scan_id == scan.id)
                      .order_by(Evidence.retrieved_at.desc(), Evidence.id))
    for finding_id, evidence in rows:
        by_finding[finding_id].append(evidence)
        result.evidence[evidence.id] = AlertEvidence.model_validate(evidence)
    risks = {}
    for risk in db.scalars(select(RiskAssessment).join(Finding, RiskAssessment.finding_id == Finding.id).where(
        RiskAssessment.scan_id == scan.id, RiskAssessment.policy_version == POLICY.version,
        RiskAssessment.finding_detected_at == Finding.detected_at,
    ).order_by(RiskAssessment.scored_at.desc(), RiskAssessment.id.desc())):
        risks.setdefault(risk.finding_id, risk)
    for finding in findings:
        key = (finding.component_id, finding.vulnerability_id)
        details = finding.match_details
        evidence = by_finding[finding.id]
        risk, cvss = risks.get(finding.id), cvss_from_evidence(details["identifiers"]["cve"], evidence)
        result.states[key] = FindingState(
            advisory_id=finding.vulnerability_id, finding_id=finding.id, identifiers=details["identifiers"],
            affected_status="previously_confirmed" if summary.status != "completed" or finding.match_status == "previously_confirmed" else "affected",
            fixed_versions=details["fixed_versions"], affected_ranges=details["affected_ranges"],
            severity=finding.severity, cvss=cvss.score if cvss else None, kev=details.get("kev"), epss=details.get("epss"),
            risk_score=float(risk.score) if risk else None, risk_priority=risk.priority if risk else None,
            evidence_ids=[row.id for row in evidence],
        )
        for row in evidence:
            if row.source == "osv" and row.external_id == finding.vulnerability_id:
                try:
                    advisory = OSVRecord.model_validate(row.payload)
                except ValidationError:
                    continue
                if advisory.id == finding.vulnerability_id:
                    result.advisories[key] = (advisory, Snapshot(row.payload, utc(row.retrieved_at), utc(row.expires_at)))
                    break
    return result


def aliases(value: FindingState) -> set[str]:
    return {value.advisory_id, *value.identifiers.get("cve", ()), *value.identifiers.get("ghsa", ())}


def signatures(advisory: OSVRecord, key: PackageKey) -> set[str]:
    return {
        json.dumps({"ranges": sorted(json.dumps(item.model_dump(), sort_keys=True) for item in row.ranges),
                    "versions": sorted(row.versions)}, sort_keys=True)
        for row in advisory.affected if same_package(key, row.package)
    }


def boundary(original: PackageState, replacement: PackageState, advisory: OSVRecord, snapshot: Snapshot) -> str | None:
    old_key = PackageKey(original.name, original.version, original.ecosystem)
    new_key = PackageKey(replacement.name, replacement.version, replacement.ecosystem)
    # Every numbered affected entry must be interpretable, including intervals unrelated to the old version.
    relevant = [row for row in advisory.affected if same_package(old_key, row.package)]
    if not relevant or advisory.withdrawn:
        return None
    old_version, new_version = parse_version(old_key.ecosystem, old_key.version), parse_version(new_key.ecosystem, new_key.version)
    spans, fixes = [], []
    try:
        for row in relevant:
            if explicit_version(new_key, row.versions) or any(intervals(span, new_version) for span in row.ranges):
                return None
            for span in row.ranges:
                for evidence, fix in intervals(span, old_version):
                    spans.append(evidence)
                    if fix:
                        fixes.append(fix)
        candidate = Match(advisory, snapshot, spans, fixes, None, [])
        candidates = verified_fixed_versions(old_key, candidate) or []
    except ValueError:
        return None
    for value in sorted(set(candidates), key=lambda item: (parse_version(old_key.ecosystem, item), item), reverse=True):
        fixed = parse_version(old_key.ecosystem, value)
        if new_version == fixed:
            return value
        if new_key.ecosystem == "npm":
            same_line = (fixed.major == new_version.major and (fixed.major != 0 or fixed.minor == new_version.minor)
                         and not fixed.prerelease and not new_version.prerelease)
        else:
            same_line = (fixed.epoch == new_version.epoch and fixed.major == new_version.major
                         and not fixed.is_prerelease and not new_version.is_prerelease)
        if same_line and new_version > fixed:
            return value
    return None


def replacement_states(analysis: AnalysisResult, current: Assessment, delta: InventoryDelta) -> dict[Key, FindingState]:
    result = {}
    by_package = {key: {item.advisory.id: item for item in matches} for key, matches in analysis.matches.items()}
    for (component_id, advisory_id), observation in current.observations.items():
        match = by_package[analysis.keys[component_id]][advisory_id]
        result[component_id, advisory_id] = FindingState(
            advisory_id=advisory_id, identifiers=identifiers(match.advisory), affected_status="affected",
            fixed_versions=observation.fixed_versions or [], affected_ranges=match.ranges,
            cvss=observation.cvss, severity=observation.severity, kev=observation.kev, epss=observation.epss,
            risk_score=observation.risk_score, risk_priority=observation.risk_priority,
            evidence_ids=observation.evidence_ids, path=trace_read(delta.new_graph.trace(component_id)),
        )
    return result


def report_findings(
    old: Historical, new: dict[Key, FindingState], delta: InventoryDelta, analysis: AnalysisResult,
    current: Assessment, complete: bool,
) -> list[FindingComparison]:
    result = []
    prior_by_component, new_by_component = defaultdict(dict), defaultdict(dict)
    for (component_id, advisory), state in old.states.items():
        prior_by_component[component_id][advisory] = state
    for (component_id, advisory), state in new.items():
        new_by_component[component_id][advisory] = state
    used: set[Key] = set()
    for (component_id, advisory), original in sorted(old.states.items()):
        pair = delta.originals[component_id]
        original.path = trace_read(delta.old_graph.trace(component_id))
        after = pair.replacement
        options = new_by_component[after.component_id] if after else {}
        exact = options.get(advisory)
        candidates = [(key, item) for key, item in options.items()
                      if key not in prior_by_component[component_id] and aliases(item) & aliases(original)]
        unique_alias = len(candidates) == 1 and sum(
            bool(aliases(candidates[0][1]) & aliases(item)) for item in prior_by_component[component_id].values()
        ) == 1
        matched = exact or (candidates[0][1] if unique_alias else None)
        if matched and after:
            used.add((after.component_id, matched.advisory_id))
        details = FindingComparison(
            classification="uncertain", outcome="UNCERTAIN", advisory_id=advisory,
            original_component=pair.original, replacement_component=after, original=original,
            replacement=matched, compatibility=pair.compatibility,
            reason_code="insufficient_evidence", explanation="The replacement evidence does not establish clearance.",
        )
        refs: set[UUID] = set(original.evidence_ids)
        if matched is not None:
            refs.update(matched.evidence_ids)
            details.classification = "remaining"
            details.outcome = "FIX_AVAILABLE_NOT_APPLIED" if matched.fixed_versions else "REMAINS_VULNERABLE"
            details.reason_code = "replacement_exact_match" if exact else "unique_advisory_alias_match"
            details.explanation = "The replacement lookup still matches this advisory for the installed package version."
        elif candidates:
            details.reason_code = "ambiguous_advisory_alias"
            details.explanation = "Multiple advisory records share aliases. Their correspondence requires review."
            refs.update(evidence_id for _, item in candidates for evidence_id in item.evidence_ids)
        elif pair.change == "removed" and complete and delta.graph_complete:
            details.classification, details.outcome = "cleared", "NOT_APPLICABLE"
            details.reason_code = "absent_from_replacement_inventory"
            details.explanation = "The canonical package occurrence is absent from the replacement SBOM with complete declared coverage."
            details.replacement = FindingState(advisory_id=advisory, identifiers=original.identifiers, affected_status="not_present")
        elif after is not None:
            query = current.query_checks.get(str(after.component_id))
            if query:
                refs.add(UUID(query))
            details.replacement = FindingState(
                advisory_id=advisory, identifiers=original.identifiers, affected_status="not_verified",
                path=trace_read(delta.new_graph.trace(after.component_id)), evidence_ids=[UUID(query)] if query else [],
            )
            old_record = old.advisories.get((component_id, advisory))
            fresh = analysis.reviewed_advisories.get(advisory)
            key = analysis.keys.get(after.component_id)
            if fresh:
                record, snapshot = fresh
                raw = evidence_row(SourceEvidence("osv", record.id, f"{OSV_API}/vulns/{record.id}", snapshot, record.published))
                current.evidence[raw["id"]] = raw
                refs.add(raw["id"])
                details.replacement.evidence_ids.append(raw["id"])
            if pair.change == "upgraded" and old_record and original.affected_status == "affected" and key:
                recorded, snap = old_record
                fixed = boundary(pair.original, after, recorded, snap)
                changed = fresh and (
                    fresh[0].withdrawn or identifiers(fresh[0]) != identifiers(recorded)
                    or signatures(fresh[0], key) != signatures(recorded, key)
                )
                if changed:
                    details.reason_code = "advisory_scope_changed"
                    details.explanation = "The advisory was withdrawn or its affected ranges or aliases changed. Review the old and current sources."
                elif fixed:
                    details.fixed_boundary = fixed
                    details.outcome = "FIX_VERSION_SATISFIED"
                    details.reason_code = "documented_boundary_satisfied"
                    details.explanation = "The replacement satisfies the stored fixed-version boundary. Complete current verification is unavailable."
                    if complete and fresh and query:
                        details.classification, details.outcome = "cleared", "VERIFIED_CLEARED"
                        details.explanation = "The replacement satisfies the advisory fix boundary, is outside its affected ranges, and the complete exact-version query corroborates it."
                        details.replacement.affected_status = "not_affected"
                elif query:
                    details.reason_code = "no_verified_fix_boundary"
                    details.explanation = "The advisory was absent from the exact-version results, but a documented fix boundary could not be verified."
            elif query:
                details.reason_code = "unmatched_without_verified_upgrade"
                details.explanation = "A source lookup no longer matches the advisory. This does not establish that a dependency change cleared it."
        details.evidence = evidence_references(refs, old, current)
        result.append(details)
    for (component_id, advisory), state in sorted(new.items()):
        if (component_id, advisory) in used:
            continue
        pair = delta.replacements[component_id]
        prior = prior_by_component[pair.original.component_id] if pair.original else {}
        alias_conflict = any(aliases(state) & aliases(item) for item in prior.values())
        known_original = pair.change == "added" or bool(pair.original and old.checked.get(str(pair.original.component_id)) in {
            "no_vulnerability_found", "vulnerability_found",
        })
        introduced = old.status == "completed" and known_original and not alias_conflict and pair.change != "uncertain"
        result.append(FindingComparison(
            classification="introduced" if introduced else "uncertain",
            outcome=("FIX_AVAILABLE_NOT_APPLIED" if state.fixed_versions else "REMAINS_VULNERABLE") if introduced else "UNCERTAIN",
            advisory_id=advisory, original_component=pair.original, replacement_component=pair.replacement,
            original=None, replacement=state, compatibility=pair.compatibility,
            reason_code="new_replacement_match" if introduced else "original_match_not_resolved",
            explanation=("The replacement scan confirms this advisory. It was not observed in the selected original analysis."
                         if introduced else "The replacement match is confirmed, but original evidence or advisory correspondence is incomplete."),
            evidence=evidence_references(set(state.evidence_ids), old, current),
        ))
    return result


def evidence_references(refs: set[UUID], old: Historical, current: Assessment) -> list[AlertEvidence]:
    values = [AlertEvidence.model_validate(current.evidence[key]) if key in current.evidence else old.evidence[key]
              for key in refs if key in current.evidence or key in old.evidence]
    return sorted(values, key=lambda item: (item.retrieved_at, item.source, item.external_id))

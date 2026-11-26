"""Compare three deterministic rankings on stored assessments or a frozen fixture replay."""

import argparse
import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.api.risk import latest_for_scan
from app.db.base import Base
from app.db.session import create_session
from app.models.inventory import Application, Component
from app.models.risk import RiskAssessment
from app.models.vulnerabilities import Evidence, Finding, FindingEvidence, Vulnerability
from app.services.intelligence.osv import OSV_API
from app.services.inventory import store_inventory
from app.services.risk.assess import prioritize
from app.services.sbom import parse_sbom

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"


def replay() -> tuple[list[RiskAssessment], str]:
    frozen = json.loads((FIXTURES / "risk-intelligence.json").read_text(encoding="utf-8"))
    path = FIXTURES / "sboms" / frozen["fixture"]
    parsed = parse_sbom(path.read_bytes())
    if frozen["fixture_sha256"] != parsed.upload_hash:
        raise ValueError("The frozen intelligence capture refers to a different SBOM revision.")
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    try:
        with Session(engine, expire_on_commit=False) as db:
            # The same inventory is replayed under controlled contexts. Advisory inputs are observed.
            variants = [
                ("Order worker production", "critical", "production", True),
                ("Order worker development", "low", "development", False),
            ]
            scans = []
            for name, criticality, environment, exposed in variants:
                app = Application(name=name, criticality=criticality, environment=environment, internet_exposed=exposed)
                db.add(app)
                db.commit()
                scans.append(store_inventory(db, app.id, path.name, parsed))
            occurrences = {
                (component.scan_id, component.name, component.version): component.id
                for component in db.scalars(select(Component).where(Component.is_root.is_(False)))
            }
            captured_at = datetime.fromisoformat(frozen["captured_at"])
            for observation in frozen["observations"]:
                advisory_id = observation["osv_id"]
                retrieved = datetime.fromisoformat(observation["osv_retrieved_at"])
                osv = Evidence(
                    id=uuid4(), source="osv", external_id=advisory_id,
                    url=f"{OSV_API}/vulns/{advisory_id}", retrieved_at=retrieved,
                    expires_at=retrieved + timedelta(hours=2), payload={"id": advisory_id},
                )
                db.add(osv)
                db.flush()
                db.add(Vulnerability(
                    id=advisory_id, affected=[], severity=[], references=[],
                    modified_at=datetime.fromisoformat(observation["osv_modified_at"]),
                    osv_evidence_id=osv.id,
                ))
                sources = observation["signals"]
                recorded = [osv]
                for source, signal in sources.items():
                    when = datetime.fromisoformat(signal["retrieved_at"])
                    evidence = Evidence(
                        id=uuid4(), source=source, external_id=observation["identifiers"]["cve"][0],
                        url=signal["url"], retrieved_at=when, expires_at=when + timedelta(hours=1),
                        source_timestamp=(
                            datetime.fromisoformat(signal["source_timestamp"]) if signal["source_timestamp"] else None
                        ),
                        payload=signal["payload"],
                    )
                    db.add(evidence)
                    recorded.append(evidence)
                db.flush()
                for scan in scans:
                    component = occurrences[(scan.id, observation["package"], observation["version"])]
                    finding = Finding(
                        scan_id=scan.id, component_id=component, vulnerability_id=advisory_id,
                        match_status="confirmed", detected_at=captured_at, severity=observation["severity"],
                        match_details={
                            "identifiers": observation["identifiers"], "package_name": observation["package"],
                            "package_version": observation["version"], "package_ecosystem": "npm",
                            "epss": sources["epss"]["payload"]["epss"], "kev": sources["kev"]["payload"]["listed"],
                            "fixed_versions": observation["fixed_versions"],
                        },
                    )
                    db.add(finding)
                    db.flush()
                    db.add_all(FindingEvidence(finding_id=finding.id, evidence_id=item.id) for item in recorded)
            db.flush()
            for scan in scans:
                prioritize(db, scan)
            return list(db.scalars(select(RiskAssessment))), frozen["captured_at"]
    finally:
        engine.dispose()


def stored(scan_ids: list[UUID]) -> list[RiskAssessment]:
    with create_session() as db:
        rows = []
        for scan_id in sorted(set(scan_ids)):
            latest = latest_for_scan(scan_id)
            rows.extend(db.scalars(
                select(RiskAssessment)
                .join(latest, latest.c.assessment_id == RiskAssessment.id)
                .where(latest.c.position == 1)
            ))
        return rows


def compare(rows: list[RiskAssessment]) -> dict[str, Any]:
    result = []
    for row in rows:
        item = row.finding_snapshot
        inputs = row.inputs
        cvss = inputs["cvss"]["score"] if inputs["cvss"] else None
        epss, kev = inputs["epss"], inputs["kev"]
        enhanced = 100 * (
            0.55 * (cvss / 10 if cvss is not None else 0.5)
            + 0.25 * (epss if epss is not None else 0.5)
            + 0.20 * (int(kev) if kev is not None else 0.5)
        )
        result.append({
            "advisory": item["vulnerability_id"],
            "application": inputs["context"]["application_name"],
            "environment": inputs["context"]["environment"],
            "package": f"{item['package_name']}@{item['package_version']}",
            "cvss_only": round(10 * cvss, 2) if cvss is not None else None,
            "cvss_epss_kev": round(enhanced, 2),
            "cyberguard": float(row.score), "priority": row.priority, "policy": row.policy_version,
        })
    rankings = {}
    for method in ("cvss_only", "cvss_epss_kev", "cyberguard"):
        rankings[method] = sorted(result, key=lambda item: (
            item[method] is None, -(item[method] or 0),
            item["advisory"], item["application"], item["package"],
        ))
    return {
        "assessment_count": len(result), "cvss_available": sum(item["cvss_only"] is not None for item in result),
        "rankings": rankings,
        "interpretation": "Descriptive comparison. No outcome labels or predictive performance estimates.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scan-id", type=UUID, action="append", help="Repeat for additional prioritized scans.")
    args = parser.parse_args()
    if args.scan_id:
        rows, captured_at = stored(args.scan_id), None
        if not rows:
            parser.error("No current assessments for those scans. Prioritize them first.")
    else:
        rows, captured_at = replay()
    result = compare(rows)
    result["input"] = "frozen order-worker fixture with two application contexts" if captured_at else "stored assessments"
    if captured_at:
        result["source_capture_timestamp"] = captured_at
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

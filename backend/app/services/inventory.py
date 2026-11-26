from dataclasses import asdict
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy.orm import Session

from app.models.inventory import Component, DependencyEdge, Scan
from app.services.sbom import ParsedSbom


def store_inventory(db: Session, application_id: UUID, filename: str, sbom: ParsedSbom) -> Scan:
    scan = Scan(
        application_id=application_id,
        status="completed",
        original_filename=filename,
        sbom_format="CycloneDX",
        sbom_spec_version=sbom.spec_version,
        upload_hash=sbom.upload_hash,
        total_components=sbom.summary.total_components,
        total_dependency_edges=sbom.summary.total_dependency_edges,
        sbom_metadata=sbom.metadata,
        summary_json=sbom.summary.model_dump(),
    )
    with db.begin():
        db.add(scan)
        db.flush()

        components = [Component(scan_id=scan.id, **asdict(item)) for item in sbom.components]
        db.add_all(components)
        db.flush()
        by_ref = {
            component.bom_ref: component.id
            for component in components
            if component.bom_ref is not None
        }
        db.add_all(
            DependencyEdge(
                scan_id=scan.id,
                source_component_id=by_ref[source],
                target_component_id=by_ref[target],
            )
            for source, target in sbom.edges
        )
        scan.completed_at = datetime.now(UTC)
    return scan

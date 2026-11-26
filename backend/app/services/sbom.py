import json
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
from math import isfinite
from typing import Any

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonValidator
from app.schemas.inventory import InventorySummary
from app.services.dependency_graph import MAX_DEPENDENCY_EDGES, SbomValidationError, build_graph
from app.services.package_identity import identity_from_purl, OSV_ECOSYSTEMS

SCHEMA_VERSIONS = {"1.5": SchemaVersion.V1_5, "1.6": SchemaVersion.V1_6}
MAX_COMPONENTS = 5_000
MAX_BOM_REF_LENGTH = 512
MAX_JSON_VALUES = 250_000


@dataclass(frozen=True)
class ParsedComponent:
    bom_ref: str | None
    name: str
    original_name: str
    version: str | None
    ecosystem: str | None
    purl: str | None
    component_type: str
    scope: str | None
    metadata_json: dict[str, Any]
    is_root: bool


@dataclass(frozen=True)
class ParsedSbom:
    spec_version: str
    upload_hash: str
    metadata: dict[str, Any]
    components: list[ParsedComponent]
    edges: tuple[tuple[str, str], ...]
    summary: InventorySummary


def json_object(fields: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in fields:
        if key in result:
            raise SbomValidationError(f"JSON contains a duplicate property {key[:80]!r}.")
        result[key] = value
    return result


def invalid_constant(value: str) -> None:
    raise SbomValidationError(f"Invalid JSON numeric constant {value!r}.")


def validate_json_values(document: dict[str, Any]) -> None:
    pending: list[tuple[Any, int]] = [(document, 0)]
    total = 1
    while pending:
        value, depth = pending.pop()
        if depth > 64:
            raise SbomValidationError("The SBOM JSON nesting exceeds 64 levels.")
        if isinstance(value, dict):
            total += 2 * len(value)
            if total > MAX_JSON_VALUES:
                raise SbomValidationError("The SBOM JSON exceeds the structural complexity limit.")
            pending.extend((item, depth + 1) for item in value.keys())
            pending.extend((item, depth + 1) for item in value.values())
        elif isinstance(value, list):
            total += len(value)
            if total > MAX_JSON_VALUES:
                raise SbomValidationError("The SBOM JSON exceeds the structural complexity limit.")
            pending.extend((item, depth + 1) for item in value)
        elif isinstance(value, float) and not isfinite(value):
            raise SbomValidationError("The SBOM JSON contains a number outside the supported range.")
        elif isinstance(value, str):
            if "\x00" in value:
                raise SbomValidationError("The SBOM JSON contains a null character.")
            try:
                value.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise SbomValidationError("The SBOM JSON contains invalid Unicode.") from exc


def preflight_inventory(document: dict[str, Any]) -> None:
    # Reject oversized inventories before the CycloneDX validator compares unique items.
    root = document.get("metadata")
    root = root.get("component") if isinstance(root, dict) else None
    components = document.get("components")
    pending = list(components) if isinstance(components, list) else []
    if isinstance(root, dict) and isinstance(root.get("components"), list):
        pending.extend(root["components"])
    count = 0
    while pending:
        count += len(pending)
        if count > MAX_COMPONENTS:
            raise SbomValidationError("The SBOM exceeds the limit of 5,000 inventory components.")
        pending = [
            child for component in pending
            if isinstance(component, dict) and isinstance(component.get("components"), list)
            for child in component["components"]
        ]

    dependencies = document.get("dependencies")
    if isinstance(dependencies, list):
        if len(dependencies) > MAX_COMPONENTS + 1:
            raise SbomValidationError("The SBOM exceeds the limit of 5,001 dependency declarations.")
        if sum(
            len(row["dependsOn"]) for row in dependencies
            if isinstance(row, dict) and isinstance(row.get("dependsOn"), list)
        ) > MAX_DEPENDENCY_EDGES:
            raise SbomValidationError("The SBOM exceeds the limit of 20,000 dependency edges.")


@lru_cache
def schema_validator(spec_version: str) -> JsonValidator:
    return JsonValidator(SCHEMA_VERSIONS[spec_version])


def load_document(content: bytes) -> tuple[dict[str, Any], str]:
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise SbomValidationError("The SBOM must be UTF-8 JSON.") from exc
    try:
        document = json.loads(text, object_pairs_hook=json_object, parse_constant=invalid_constant)
    except json.JSONDecodeError as exc:
        raise SbomValidationError(f"Invalid JSON at line {exc.lineno}, column {exc.colno}.") from exc
    except SbomValidationError:
        raise
    except (RecursionError, ValueError) as exc:
        raise SbomValidationError("JSON is nested too deeply or contains an oversized number.") from exc

    if not isinstance(document, dict):
        raise SbomValidationError("The SBOM must be a JSON object.")
    if document.get("bomFormat") != "CycloneDX":
        raise SbomValidationError("Unsupported SBOM format. Expected CycloneDX JSON.")
    spec_version = document.get("specVersion")
    if not isinstance(spec_version, str) or spec_version not in SCHEMA_VERSIONS:
        raise SbomValidationError("Unsupported CycloneDX version. Use 1.5 or 1.6.")

    validate_json_values(document)
    preflight_inventory(document)
    error = schema_validator(spec_version).validate_str(text)
    if error is not None:
        detail = error.data
        path = detail.json_path[:180]
        reason = detail.message if detail.validator == "required" else str(detail.validator)
        raise SbomValidationError(
            f"CycloneDX {spec_version} schema validation failed at {path}: {reason[:180]}."
        )
    return document, spec_version


def parse_component(raw: dict[str, Any], *, is_root: bool) -> ParsedComponent:
    name = raw["name"]
    if not name.strip():
        raise SbomValidationError("A component has an empty name.")
    bom_ref = raw.get("bom-ref")
    if bom_ref is not None and (not bom_ref.strip() or len(bom_ref) > MAX_BOM_REF_LENGTH):
        raise SbomValidationError("A component BOM reference is blank or exceeds 512 characters.")

    purl = raw.get("purl")
    ecosystem = None
    version = raw.get("version") or None
    if purl is not None:
        try:
            identity = identity_from_purl(purl, name, version)
        except ValueError as exc:
            raise SbomValidationError(f"{exc} Component {name[:100]!r}.") from exc
        ecosystem, version, purl = identity.ecosystem, identity.version, identity.purl
        if ecosystem in OSV_ECOSYSTEMS:
            name = identity.name

    metadata = {key: raw[key] for key in ("supplier", "description", "licenses", "group") if key in raw}
    constraints = [
        item["value"] for item in raw.get("properties", [])
        if item.get("name") == f"cyberguard:{ecosystem}:constraint" and isinstance(item.get("value"), str)
    ]
    if constraints:
        metadata["declared_constraints"] = constraints
    return ParsedComponent(
        bom_ref=bom_ref,
        name=name,
        original_name=raw["name"],
        version=version,
        ecosystem=ecosystem,
        purl=purl,
        component_type=raw["type"],
        scope=raw.get("scope"),
        metadata_json=metadata,
        is_root=is_root,
    )


def parse_sbom(content: bytes) -> ParsedSbom:
    upload_hash = sha256(content).hexdigest()
    document, spec_version = load_document(content)
    metadata = document.get("metadata", {})
    root = metadata.get("component")
    pending = [(raw, False) for raw in reversed(document.get("components", []))]
    if root is not None:
        pending.append((root, True))

    components: list[ParsedComponent] = []
    refs: set[str] = set()
    unreferenced: set[str] = set()
    while pending:
        raw, is_root = pending.pop()
        component = parse_component(raw, is_root=is_root)
        if component.bom_ref is not None:
            if component.bom_ref in refs:
                raise SbomValidationError(f"Duplicate component BOM reference: {component.bom_ref[:120]!r}.")
            refs.add(component.bom_ref)
        elif not is_root:
            key = json.dumps(raw, sort_keys=True)
            if key in unreferenced:
                raise SbomValidationError("The SBOM repeats a component without a BOM reference.")
            unreferenced.add(key)
        components.append(component)
        if len(components) > MAX_COMPONENTS + (root is not None):
            raise SbomValidationError("The SBOM exceeds the limit of 5,000 inventory components.")
        pending.extend((child, False) for child in reversed(raw.get("components", [])))

    inventory = [component for component in components if not component.is_root]
    if not inventory:
        raise SbomValidationError("The SBOM contains no inventory components.")

    root_ref = root.get("bom-ref") if root else None
    graph = build_graph(refs, root_ref, document.get("dependencies", []))
    distribution = Counter(component.ecosystem or "unknown" for component in inventory)
    missing_versions = sum(component.version is None for component in inventory)
    warnings = list(graph.warnings)
    if missing_versions:
        warnings.append(f"{missing_versions} inventory component(s) lack a version.")
    if any(component.bom_ref is None for component in inventory):
        warnings.append("Inventory components without BOM references cannot be linked to dependency edges.")
    if any(component.scope is None for component in inventory):
        warnings.append("Scope was omitted for some components.")
    if any(component.ecosystem not in OSV_ECOSYSTEMS for component in inventory):
        warnings.append("Unsupported or unidentified ecosystems are retained as inventory only.")
    if document.get("compositions"):
        warnings.append("CycloneDX composition declarations were not used to establish inventory completeness.")

    return ParsedSbom(
        spec_version=spec_version,
        upload_hash=upload_hash,
        metadata={
            "serial_number": document.get("serialNumber"),
            "document_version": document.get("version", 1),
            "timestamp": metadata.get("timestamp"),
            "root_name": root.get("name") if root else None,
            "root_bom_ref": root_ref,
            "dependency_graph_complete": (
                graph.declarations_complete
                and all(component.bom_ref is not None for component in inventory)
                and not document.get("compositions")
            ),
        },
        components=components,
        edges=graph.edges,
        summary=InventorySummary(
            total_components=len(inventory),
            total_dependency_edges=len(graph.edges),
            ecosystem_distribution=dict(distribution),
            direct_dependency_count=graph.direct_count,
            transitive_dependency_count=graph.transitive_count,
            components_with_missing_versions=missing_versions,
            root_bom_ref=root_ref,
            has_cycles=graph.has_cycles,
            warnings=warnings,
        ),
    )

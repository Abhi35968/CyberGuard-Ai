from collections import defaultdict
from dataclasses import dataclass
import re
from uuid import UUID

from packaging.specifiers import InvalidSpecifier, SpecifierSet

from app.models.inventory import Component, DependencyEdge, Scan
from app.schemas.comparison import Change, Compatibility, ComponentChange, DependencyChange, PackageState
from app.services.package_identity import component_identity, parse_version
from app.services.risk.impact import InventoryGraph


def package(component: Component | None) -> PackageState | None:
    if component is None:
        return None
    key, _ = component_identity(component)
    return PackageState(
        component_id=component.id, name=key.name if key else component.name, version=component.version,
        ecosystem=key.ecosystem if key else component.ecosystem, purl=component.purl, bom_ref=component.bom_ref,
    )


def npm_satisfies(version: str, specifier: str) -> bool:
    installed = parse_version("npm", version)
    if installed.prerelease:
        # npm prereleases require an explicitly matching comparator tuple.
        return installed == parse_version("npm", specifier.lstrip("="))
    if specifier.startswith(("^", "~")):
        start = parse_version("npm", specifier[1:])
        major, minor, patch = start.major, start.minor, start.patch
        if specifier[0] == "~" or (major == 0 and minor > 0):
            upper = f"{major}.{minor + 1}.0"
        elif major == 0:
            upper = f"0.0.{patch + 1}"
        else:
            upper = f"{major + 1}.0.0"
        return start <= installed < parse_version("npm", upper)
    checks = []
    for token in specifier.split():
        operator, raw = re.fullmatch(r"(>=|<=|>|<|=)?(\S+)", token).groups()
        parse_version("npm", raw)
        checks.append(installed.match((operator if operator and operator != "=" else "==") + raw))
    if not checks:
        raise ValueError("Missing comparator.")
    return all(checks)


def compatibility(after: Component | None) -> Compatibility:
    if after is None:
        return Compatibility(status="NOT_APPLICABLE", detail="The replacement inventory has no paired component.")
    key, _ = component_identity(after)
    constraints = after.metadata_json.get("declared_constraints", [])
    if not constraints:
        return Compatibility(status="NO_METADATA", detail="No reliable declared constraint was supplied for this component.")
    if key is None or len(constraints) > 20 or any(not item.strip() or len(item) > 256 for item in constraints):
        return Compatibility(status="UNRESOLVED", detail="The component identity or declared constraint set cannot be evaluated.")
    try:
        outcomes = [
            npm_satisfies(key.version, item.strip()) if key.ecosystem == "npm"
            else SpecifierSet(item).contains(parse_version("PyPI", key.version))
            for item in constraints
        ]
    except (ValueError, InvalidSpecifier):
        return Compatibility(status="UNRESOLVED", constraints=constraints,
                             detail="At least one declared constraint is unsupported. Review it in the project manifest.")
    passed = all(outcomes)
    return Compatibility(
        status="DECLARED_CONSTRAINTS_SATISFIED" if passed else "INCOMPATIBLE", constraints=constraints,
        detail=("The version satisfies the supplied constraints. Project compatibility requires testing."
                if passed else "The installed version does not satisfy at least one constraint declared in the replacement SBOM."),
    )


@dataclass
class Inventory:
    scan: Scan
    components: list[Component]
    edges: list[DependencyEdge]

    def graph(self) -> InventoryGraph:
        return InventoryGraph(self.scan, self.components, self.edges)


@dataclass
class InventoryDelta:
    components: list[ComponentChange]
    dependencies: list[DependencyChange]
    originals: dict[UUID, ComponentChange]
    replacements: dict[UUID, ComponentChange]
    coverage_complete: bool
    graph_complete: bool
    old_graph: InventoryGraph
    new_graph: InventoryGraph


def groups(inventory: Inventory) -> tuple[dict[tuple[str, str], list[Component]], list[Component]]:
    identified = defaultdict(list)
    unresolved = []
    for component in inventory.components:
        if component.is_root:
            continue
        key, _ = component_identity(component)
        if key:
            identified[key.ecosystem, key.name].append(component)
        else:
            unresolved.append(component)
    return identified, unresolved


def version_key(component: Component):
    key, _ = component_identity(component)
    assert key is not None
    return key.version if key.ecosystem == "npm" else parse_version(key.ecosystem, key.version)


def changes(original: Inventory, replacement: Inventory) -> InventoryDelta:
    old, unknown_old = groups(original)
    new, unknown_new = groups(replacement)
    result: list[ComponentChange] = []
    old_map, new_map = {}, {}

    def add(change: Change, before: Component | None, after: Component | None, note: str = "") -> None:
        metadata_changed = bool(before and after and (
            before.metadata_json, before.scope, before.component_type,
        ) != (after.metadata_json, after.scope, after.component_type))
        if before and after:
            if version_key(before) == version_key(after):
                change = "metadata_changed" if metadata_changed else "unchanged"
            else:
                ecosystem = component_identity(before)[0].ecosystem
                old_version = parse_version(ecosystem, before.version)
                new_version = parse_version(ecosystem, after.version)
                if new_version == old_version:
                    change, note = "uncertain", "Different npm build variants have equal version precedence."
                else:
                    change = "upgraded" if new_version > old_version else "downgraded"
        item = ComponentChange(
            change=change, original=package(before), replacement=package(after),
            metadata_changed=metadata_changed, explanation=note, compatibility=compatibility(after),
        )
        result.append(item)
        if before:
            old_map[before.id] = item
        if after:
            new_map[after.id] = item

    for component in unknown_old:
        add("uncertain", component, None, "The original component has no supported exact registry identity.")
    for component in unknown_new:
        add("uncertain", None, component, "The replacement component has no supported exact registry identity.")
    for key in sorted(old.keys() | new.keys()):
        before, after = list(old.get(key, [])), list(new.get(key, []))
        by_old, by_new = defaultdict(list), defaultdict(list)
        for component in before:
            by_old[version_key(component)].append(component)
        for component in after:
            by_new[version_key(component)].append(component)
        paired_old, paired_new = set(), set()
        for version, items in by_old.items():
            matches = by_new[version]
            if len(items) == len(matches) == 1:
                add("unchanged", items[0], matches[0])
                paired_old.add(items[0].id)
                paired_new.add(matches[0].id)
        before = [component for component in before if component.id not in paired_old]
        after = [component for component in after if component.id not in paired_new]
        if len(before) == len(after) == 1:
            add("unchanged", before.pop(), after.pop())
        for component in before:
            ambiguous = bool(after or unknown_new)
            add("uncertain" if ambiguous else "removed", component, None,
                "No unique replacement occurrence could be verified." if ambiguous else "")
        for component in after:
            ambiguous = bool(before or unknown_old)
            add("uncertain" if ambiguous else "added", None, component,
                "No unique original occurrence could be verified." if ambiguous else "")
    old_graph, new_graph = original.graph(), replacement.graph()
    coverage = not any(item.change == "uncertain" for item in result)
    graph_complete = coverage and old_graph.complete and new_graph.complete
    dependencies = dependency_changes(original, replacement, result, old_graph, new_graph) if graph_complete else []
    return InventoryDelta(result, dependencies, old_map, new_map, coverage, graph_complete, old_graph, new_graph)


def dependency_changes(original, replacement, items, old_graph, new_graph) -> list[DependencyChange]:
    labels = {0: "Application root"}
    before, after = {old_graph.root: 0}, {new_graph.root: 0}
    result = []
    for index, item in enumerate(items, 1):
        state = item.replacement or item.original
        labels[index] = f"{state.name} ({state.ecosystem})"
        if item.original:
            before[item.original.component_id] = index
        if item.replacement:
            after[item.replacement.component_id] = index
        if item.original and item.replacement:
            previous = old_graph.trace(item.original.component_id).relationship
            current = new_graph.trace(item.replacement.component_id).relationship
            if {previous, current} == {"direct", "transitive"}:
                result.append(DependencyChange(change="relationship_changed", component=labels[0], dependency=labels[index],
                                               previous_relationship=previous, current_relationship=current))
    old_edges = {(before[edge.source_component_id], before[edge.target_component_id]) for edge in original.edges}
    new_edges = {(after[edge.source_component_id], after[edge.target_component_id]) for edge in replacement.edges}
    for change, entries in (("added", new_edges - old_edges), ("removed", old_edges - new_edges)):
        result.extend(DependencyChange(change=change, component=labels[source], dependency=labels[target])
                      for source, target in sorted(entries))
    return result

from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass

MAX_DEPENDENCY_EDGES = 20_000


class SbomValidationError(ValueError):
    pass


@dataclass(frozen=True)
class DependencyGraph:
    edges: tuple[tuple[str, str], ...]
    direct_count: int | None
    transitive_count: int | None
    has_cycles: bool
    warnings: tuple[str, ...]
    declarations_complete: bool = False


def build_graph(
    component_refs: set[str],
    root_ref: str | None,
    dependencies: Iterable[dict],
) -> DependencyGraph:
    adjacency: dict[str, set[str]] = {}
    warnings: list[str] = []
    for entry in dependencies:
        source = entry["ref"]
        if source not in component_refs:
            raise SbomValidationError(f"Unresolved dependency source: {source[:120]!r}.")
        if source in adjacency:
            raise SbomValidationError(f"Duplicate dependency declaration for {source[:120]!r}.")
        targets = set(entry.get("dependsOn", ()))
        for target in targets:
            if target not in component_refs:
                raise SbomValidationError(f"Unresolved dependency target: {target[:120]!r}.")
        adjacency[source] = targets
        if entry.get("provides") and not warnings:
            warnings.append("CycloneDX provides relationships were excluded from the dependency graph.")

    edges = tuple(sorted((source, target) for source, targets in adjacency.items() for target in targets))
    if len(edges) > MAX_DEPENDENCY_EDGES:
        raise SbomValidationError("The SBOM exceeds the limit of 20,000 dependency edges.")

    indegree = dict.fromkeys(component_refs, 0)
    for _, target in edges:
        indegree[target] += 1
    pending = deque(ref for ref, degree in indegree.items() if degree == 0)
    visited_count = 0
    while pending:
        ref = pending.popleft()
        visited_count += 1
        for target in adjacency.get(ref, ()):
            indegree[target] -= 1
            if indegree[target] == 0:
                pending.append(target)
    has_cycles = visited_count != len(component_refs)
    if has_cycles:
        warnings.append("The declared dependency graph contains a cycle.")

    if root_ref is None:
        warnings.append("The SBOM does not identify an application root with a BOM reference.")
        return DependencyGraph(edges, None, None, has_cycles, tuple(warnings))
    if root_ref not in adjacency:
        warnings.append("The application root has no dependency declaration. Dependency counts are unknown.")
        return DependencyGraph(edges, None, None, has_cycles, tuple(warnings))

    direct = adjacency[root_ref] - {root_ref}
    reached = {root_ref, *direct}
    pending = deque(direct)
    while pending:
        ref = pending.popleft()
        for target in adjacency.get(ref, ()):
            if target not in reached:
                reached.add(target)
                pending.append(target)

    if reached - adjacency.keys():
        warnings.append("Some reachable components have no dependency declaration. Additional edges may be missing.")
    if component_refs - reached:
        warnings.append("Some components with BOM references have no declared path from the application root.")

    complete = not (reached - adjacency.keys()) and not (component_refs - reached)
    return DependencyGraph(
        edges, len(direct), len(reached - direct - {root_ref}), has_cycles, tuple(warnings), complete,
    )

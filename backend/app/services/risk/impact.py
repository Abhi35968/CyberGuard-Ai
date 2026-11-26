from dataclasses import dataclass
from uuid import UUID

import networkx as nx

from app.models.inventory import Component, DependencyEdge, Scan

MAX_PATHS = (1 << 53) - 1
LEGACY_GAPS = (
    "Some reachable components",
    "Some components with BOM references",
    "Inventory components without BOM references",
    "CycloneDX composition declarations",
)


@dataclass(frozen=True)
class PathNode:
    component_id: UUID
    bom_ref: str | None
    name: str
    version: str | None


@dataclass(frozen=True)
class Trace:
    relationship: str
    depth: int | None
    observed_depth: int | None
    shortest_path: tuple[PathNode, ...]
    path_count: int | None
    graph_complete: bool
    cyclic_path_region: bool
    path_count_overflow: bool


def graph_complete(scan: Scan) -> bool:
    stored = scan.sbom_metadata.get("dependency_graph_complete")
    if isinstance(stored, bool):
        return stored
    summary = scan.summary_json
    warnings = summary.get("warnings")
    return (
        isinstance(summary.get("direct_dependency_count"), int)
        and isinstance(warnings, list)
        and not any(warning.startswith(LEGACY_GAPS) for warning in warnings if isinstance(warning, str))
    )


class InventoryGraph:
    def __init__(self, scan: Scan, components: list[Component], edges: list[DependencyEdge]) -> None:
        self.components = {component.id: component for component in components}
        roots = [
            component.id for component in components if component.is_root
            and component.bom_ref is not None and component.bom_ref == scan.sbom_metadata.get("root_bom_ref")
        ]
        self.root = roots[0] if len(roots) == 1 else None
        self.complete = self.root is not None and graph_complete(scan)
        self.predecessors: dict[UUID, UUID] = {}
        self.path_counts: dict[UUID, int] = {}
        self.cycle_region: set[UUID] = set()
        if self.root is None:
            return

        def sort_node(node_id: UUID) -> tuple[str, UUID]:
            return self.components[node_id].bom_ref or "", node_id

        graph = nx.DiGraph()
        graph.add_nodes_from(sorted(self.components, key=sort_node))
        known_edges = (
            (edge.source_component_id, edge.target_component_id)
            for edge in edges
            if edge.source_component_id in self.components and edge.target_component_id in self.components
        )
        graph.add_edges_from(sorted(known_edges, key=lambda pair: (sort_node(pair[0]), sort_node(pair[1]))))
        self.predecessors = {child: parent for parent, child in nx.bfs_edges(graph, self.root)}
        reachable = graph.subgraph({self.root, *self.predecessors})
        cyclic = {
            node for region in nx.strongly_connected_components(reachable)
            for node in region if len(region) > 1 or reachable.has_edge(node, node)
        }
        if cyclic:
            self.cycle_region = {node for layer in nx.bfs_layers(reachable, cyclic) for node in layer}
        if not self.complete:
            return
        acyclic = reachable.subgraph(set(reachable) - self.cycle_region)
        self.path_counts = dict.fromkeys(acyclic, 0)
        if self.root in acyclic:
            self.path_counts[self.root] = 1
        for source in nx.topological_sort(acyclic):
            for target in acyclic.successors(source):
                self.path_counts[target] = min(MAX_PATHS + 1, self.path_counts[target] + self.path_counts[source])

    def trace(self, component_id: UUID) -> Trace:
        if component_id not in self.predecessors:
            return Trace("unknown", None, None, (), None, self.complete, False, False)
        path = [component_id]
        while path[-1] in self.predecessors:
            path.append(self.predecessors[path[-1]])
        nodes = tuple(
            PathNode(component.id, component.bom_ref, component.name, component.version)
            for component in (self.components[node] for node in reversed(path))
        )
        observed = len(path) - 1
        depth = observed if self.complete or observed == 1 else None
        relationship = "direct" if observed == 1 else "transitive" if depth is not None else "unknown"
        count = self.path_counts.get(component_id)
        overflow = count is not None and count > MAX_PATHS
        return Trace(
            relationship, depth, observed, nodes, None if overflow else count, self.complete,
            component_id in self.cycle_region, overflow,
        )

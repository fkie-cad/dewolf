"""Module for splitting the dependency graph of the conditional out-of-SSA renaming into variable classes."""

import random
from dataclasses import dataclass
from itertools import combinations, product
from logging import debug
from operator import attrgetter
from typing import Dict, List, Optional, Set, Tuple

import numpy as np
from decompiler.pipeline.ssa.conditional_attribute_helper import cannot_share_name
from decompiler.pipeline.ssa.dependency_graph import DependencyNode
from decompiler.pipeline.ssa.value_interferencegraph import can_be_in_same_class
from decompiler.structures.interferencegraph import InterferenceGraph
from networkx import Graph, all_simple_edge_paths, connected_components, has_path, minimum_cut, shortest_path_length, subgraph_view
from scipy.optimize import Bounds, LinearConstraint, milp


@dataclass
class StCut:
    """A minimum s-t-cut of a dependency graph, separating the nodes `source` and `sink`."""

    source: DependencyNode
    sink: DependencyNode
    source_side: Set[DependencyNode]
    sink_side: Set[DependencyNode]
    weight: float


class VariableClassSplitter:
    """
    Split a dependency graph such that no connected component contains two nodes that must be separated, i.e., may not share a name.
    The connected components of the result are the variable classes.
    """

    # Strategies 2 and 3 only consider paths up to this length (relative to the approximate diameter) in the LP.
    PATH_LENGTH_FACTOR = 0.1
    PATH_LENGTH_OFFSET = 4
    # Strategy 3 adds the paths of this many interfering pairs to the LP in each round.
    PAIRS_PER_ROUND = 10
    # Number of nodes from which the diameter approximation computes the shortest paths.
    DIAMETER_SAMPLES = 8

    def __init__(self, interference_graph: InterferenceGraph, strategy: int):
        """
        :param interference_graph: The interference graph, whose nodes are the nodes of the dependency graph.
        :param strategy: The strategy used to split the graph, see split.
        """
        self.interference_graph = interference_graph
        self.strategy = strategy

    def split(self, dependency_graph: Graph) -> Graph:
        """
        Split the dependency graph such that no connected component contains two variables that must be separated. The given graph is
        modified in place.

        The connected components of the returned graph are the variable classes. The strategy is selected by the weights file (ConditionalWeights.strategy):
        - 0: compute every needed s-t-cut and apply the lightest first. An s-t-cut is only applied if still necessary.
        - 1: apply the s-t-cuts one after another, without sorting by weight -> lower runtime, but worse approximation factor.
        - 2: use an LP solver to compute a multicut. Due to runtime constraints only paths up to a certain dynamic length are
             considered; the remaining pairs (connected by long paths) are separated by s-t-cuts.
        - 3: round-based version of strategy 2. Enumerating the paths of all pairs is expensive, solving the LP comparatively cheap,
             so the paths of only a few pairs are added in each round, until the LP solution separates all pairs.
        - 4: greedy merging. Merge along the edges in order of decreasing score whenever the two classes contain no pair that must be
             separated. No cuts, no LP.
        """
        strategies = {
            0: self._cut_lightest_first,
            1: self._cut_in_order,
            2: self._cut_by_lp,
            3: self._cut_by_lp_in_rounds,
            4: self._merge_greedily,
        }
        if self.strategy not in strategies:
            raise Exception("This Multicut Algorithm is currently not implemented")
        self._remove_forced_cuts(dependency_graph)
        return strategies[self.strategy](dependency_graph)

    def _remove_forced_cuts(self, dependency_graph: Graph) -> None:
        """
        Remove the edges between nodes that cannot share a name: every valid split removes them, so removing them up front keeps them
        from influencing the choice of the remaining cuts.
        """
        dependency_graph.remove_edges_from(
            [(node_1, node_2) for node_1, node_2 in dependency_graph.edges if cannot_share_name(self.interference_graph, node_1, node_2)]
        )

    def _cut_lightest_first(self, graph: Graph) -> Graph:
        """Strategy 0: compute the s-t-cuts of all interfering pairs of a component, then apply the needed ones, lightest first."""
        for component in list(connected_components(graph)):
            component_graph = self._component_view(graph, component)
            cuts = [self._minimum_cut(component_graph, source, sink) for source, sink in self._interfering_pairs(component_graph)]
            cuts.sort(key=attrgetter("weight"))
            for cut in cuts:
                if has_path(component_graph, cut.source, cut.sink):
                    self._remove_edges_between(graph, cut.source_side, cut.sink_side)
        return graph

    def _cut_in_order(self, graph: Graph) -> Graph:
        """Strategy 1: separate the interfering pairs of each component by s-t-cuts, one after another."""
        for component in list(connected_components(graph)):
            component_graph = self._component_view(graph, component)
            for source, sink in self._interfering_pairs(component_graph):
                if has_path(component_graph, source, sink):
                    cut = self._minimum_cut(component_graph, source, sink)
                    self._remove_edges_between(graph, cut.source_side, cut.sink_side)
        return graph

    def _cut_by_lp(self, graph: Graph) -> Graph:
        """Strategy 2: separate the interfering pairs of each component by a multicut computed with an LP solver."""
        for component in list(connected_components(graph)):
            self._cut_component_by_lp(graph, component)
        self._separate_remaining_pairs(graph)
        return graph

    def _cut_component_by_lp(self, graph: Graph, component: Set[DependencyNode]) -> None:
        """Remove the edges of a multicut that separates all short paths between the interfering pairs of the given component."""
        component_graph = self._component_view(graph, component)
        edges, weights = self._edges_and_scores(component_graph)
        if not edges:
            return
        interfering_pairs = self._interfering_pairs(component_graph)
        diameter = self._approximate_diameter(component_graph)
        paths = []
        for source, sink in interfering_pairs:
            paths.extend(self._short_paths(component_graph, source, sink, diameter))
        if not paths:
            return
        graph.remove_edges_from(self._solve_multicut_lp(self._encode_paths(paths, edges), weights, edges))

    def _cut_by_lp_in_rounds(self, graph: Graph) -> Graph:
        """Strategy 3: like strategy 2, but the LP only contains the paths of a few interfering pairs per round."""
        for component in list(connected_components(graph)):
            self._cut_component_by_lp_in_rounds(graph, component)
        self._separate_remaining_pairs(graph)
        return graph

    def _cut_component_by_lp_in_rounds(self, graph: Graph, component: Set[DependencyNode]) -> None:
        """
        Add the short paths of some interfering pairs to the LP and solve it, until the LP solution also separates all pairs whose paths
        were not added yet, or no pair with a short path is left. Then the edges of the last solution are removed.
        """
        component_graph = self._component_view(graph, component)
        edges, weights = self._edges_and_scores(component_graph)
        if not edges:
            return
        interfering_pairs = list(self._interfering_pairs(component_graph))
        if not interfering_pairs:
            return
        constraint_rows = []
        next_pair_index = 0
        diameter = self._approximate_diameter(component_graph)
        # Deterministic seed, so that the LP solver always gets the same input for the same graph.
        random.seed(hash(tuple(sorted(weights))))
        removed_edges = []
        while round_paths := self._paths_of_next_round(component_graph, interfering_pairs, next_pair_index, diameter):
            constraint_rows.extend(self._encode_paths(round_paths, edges))
            removed_edges = self._solve_multicut_lp(constraint_rows, weights, edges)
            remaining_graph = Graph(component_graph)
            remaining_graph.remove_edges_from(removed_edges)
            next_pair_index = self._index_of_connected_pair(remaining_graph, interfering_pairs)
            if next_pair_index is None:
                break
        graph.remove_edges_from(removed_edges)

    def _paths_of_next_round(
        self, component_graph: Graph, interfering_pairs: List[Tuple[DependencyNode, DependencyNode]], next_pair_index: int, diameter: int
    ) -> List[List[Tuple[DependencyNode, DependencyNode]]]:
        """
        Remove up to PAIRS_PER_ROUND pairs from the given list (starting with the given index, then at random) and return their short
        paths. If none of them has a short path, take further pairs until one has.
        """
        paths = []
        for _ in range(min(self.PAIRS_PER_ROUND, len(interfering_pairs))):
            source, sink = interfering_pairs.pop(next_pair_index)
            paths.extend(self._short_paths(component_graph, source, sink, diameter))
            if interfering_pairs:
                next_pair_index = random.randint(0, len(interfering_pairs) - 1)
        while not paths and interfering_pairs:
            source, sink = interfering_pairs.pop(random.randint(0, len(interfering_pairs) - 1))
            paths.extend(self._short_paths(component_graph, source, sink, diameter))
        return paths

    def _merge_greedily(self, graph: Graph) -> Graph:
        """
        Strategy 4: agglomerative merging.

        Starting from singletons, merge along the edges in order of decreasing score
        whenever the two current classes contain no pair that must be separated. Returns a forest whose components are the classes.
        """
        # Every class is represented by one of its nodes; representative_of maps each node to the representative of its class.
        representative_of = {node: node for node in graph.nodes}
        members_of_class = {node: [node] for node in graph.nodes}
        split_dependency_graph = Graph()
        split_dependency_graph.add_nodes_from(graph.nodes)
        for node_1, node_2, score in sorted(graph.edges(data="score"), key=self._greedy_edge_order, reverse=True):
            class_representative_1, class_representative_2 = representative_of[node_1], representative_of[node_2]
            if class_representative_1 == class_representative_2:
                continue
            # The members of a class can be in the same class and do not interfere, so we compare one member of each class.
            members_1, members_2 = members_of_class[class_representative_1], members_of_class[class_representative_2]
            if not can_be_in_same_class(members_1[0], members_2[0]) or self.interference_graph.classes_interfere(members_1, members_2):
                continue
            if len(members_of_class[class_representative_1]) < len(members_of_class[class_representative_2]):
                class_representative_1, class_representative_2 = class_representative_2, class_representative_1
            for member in members_of_class[class_representative_2]:
                representative_of[member] = class_representative_1
            members_of_class[class_representative_1].extend(members_of_class.pop(class_representative_2))
            split_dependency_graph.add_edge(node_1, node_2, score=score)
        return split_dependency_graph

    @staticmethod
    def _greedy_edge_order(edge: Tuple[DependencyNode, DependencyNode, float]) -> Tuple[float, List[str]]:
        """Sort key for strategy 4: the score, ties broken by the names of the end nodes (independent of the hash seed)."""
        node_1, node_2, score = edge
        return score, sorted((str(node_1), str(node_2)))

    def _interfering_pairs(self, graph: Graph) -> List[Tuple[DependencyNode, DependencyNode]]:
        """Return all pairs of nodes in the same connected component of the given graph that must be separated."""
        interfering_pairs = []
        for component in connected_components(graph):
            # A component is a set, whose order depends on the hash seed, so take its nodes in the order of the graph.
            nodes = [node for node in graph if node in component]
            interfering_pairs.extend(self.interference_graph.get_subgraph_of(nodes).edges)
            same_group_nodes: Dict[DependencyNode, List[DependencyNode]] = dict()
            for node in nodes:
                for representative in same_group_nodes:
                    if can_be_in_same_class(representative, node):
                        same_group_nodes[representative].append(node)
                        break
                else:
                    same_group_nodes[node] = [node]
            for group_1, group_2 in combinations(same_group_nodes.values(), 2):
                interfering_pairs.extend(product(group_1, group_2))
        return interfering_pairs

    @staticmethod
    def _component_view(graph: Graph, component: Set[DependencyNode]) -> Graph:
        """
        Return a view of the subgraph induced by the given component that iterates its nodes and edges in the order of the graph.
        graph.subgraph(component) iterates over the component set for small components, so its order would depend on the hash seed.
        """
        return subgraph_view(graph, filter_node=component.__contains__)

    @staticmethod
    def _minimum_cut(graph: Graph, source: DependencyNode, sink: DependencyNode) -> StCut:
        """Compute a minimum s-t-cut of the given graph, weighted by the edge scores."""
        weight, (source_side, sink_side) = minimum_cut(graph, source, sink, capacity="score")
        return StCut(source, sink, source_side, sink_side, weight)

    @staticmethod
    def _remove_edges_between(graph: Graph, side_1: Set[DependencyNode], side_2: Set[DependencyNode]) -> None:
        """Remove all edges of the given graph between the two given sets of nodes."""
        graph.remove_edges_from([(node_1, node_2) for node_1 in side_1 for node_2 in graph.neighbors(node_1) if node_2 in side_2])

    def _separate_remaining_pairs(self, graph: Graph) -> None:
        """Separate the interfering pairs that the LP missed because of the path length condition by s-t-cuts (usually only a few)."""
        for source, sink in self._interfering_pairs(graph):
            if has_path(graph, source, sink):
                cut = self._minimum_cut(graph, source, sink)
                self._remove_edges_between(graph, cut.source_side, cut.sink_side)

    @staticmethod
    def _edges_and_scores(graph: Graph) -> Tuple[List[Tuple[DependencyNode, DependencyNode]], List[float]]:
        """Return the edges of the given graph and their scores, in the same order."""
        edges_with_scores = list(graph.edges(data="score"))
        return [(node_1, node_2) for node_1, node_2, _ in edges_with_scores], [score for _, _, score in edges_with_scores]

    def _short_paths(
        self, graph: Graph, source: DependencyNode, sink: DependencyNode, diameter: int
    ) -> List[List[Tuple[DependencyNode, DependencyNode]]]:
        """Return all simple paths (as lists of edges) between source and sink whose length is bounded relative to the diameter."""
        return list(all_simple_edge_paths(graph, source, sink, self.PATH_LENGTH_FACTOR * diameter + self.PATH_LENGTH_OFFSET))

    @staticmethod
    def _encode_paths(
        paths: List[List[Tuple[DependencyNode, DependencyNode]]], edges: List[Tuple[DependencyNode, DependencyNode]]
    ) -> List[List[float]]:
        """Encode the paths as rows of the LP constraint matrix: one entry per edge, set to 1 iff the edge is part of the path."""
        rows = []
        for path in paths:
            row = np.zeros(len(edges)).tolist()
            for edge in path:
                if edge in edges:
                    row[edges.index(edge)] = 1
                else:
                    row[edges.index((edge[1], edge[0]))] = 1
            rows.append(row)
        return rows

    @staticmethod
    def _solve_multicut_lp(
        rows: List[List[float]], weights: List[float], edges: List[Tuple[DependencyNode, DependencyNode]]
    ) -> List[Tuple[DependencyNode, DependencyNode]]:
        """Return the edges of minimum total weight such that each path (row) contains at least one of them."""
        constraint = LinearConstraint(rows, np.ones((len(rows),)), np.inf)
        result = milp(c=weights, integrality=np.ones(len(weights)), bounds=Bounds(0, 1), constraints=constraint)
        if not result.success:
            raise Exception("Something went wrong while solving the LP")
        if result.status != 0:
            debug(f"LP-Solver: Status: {result.status}; Bound: {result.mip_dual_bound}")
        return [edges[index] for index, selected in enumerate(result.x) if selected == 1]

    def _approximate_diameter(self, graph: Graph) -> int:
        """Approximate the diameter of the given graph by the longest shortest path from some nodes, chosen with a fixed seed."""
        if graph.number_of_edges() == 0 or graph.number_of_nodes() == 0:
            return 0
        nodes = sorted(graph.nodes(), key=lambda node: f"{node.name}{node.ssa_label}")
        random.seed(str([(node.name, node.ssa_label) for node in nodes]))  # a str seed does not depend on the hash seed
        maximum = 0
        for _ in range(self.DIAMETER_SAMPLES):
            path_lengths = shortest_path_length(graph, nodes[random.randint(0, len(nodes) - 1)])
            maximum = max(max(path_lengths.values()), maximum)
        return maximum

    @staticmethod
    def _index_of_connected_pair(graph: Graph, pairs: List[Tuple[DependencyNode, DependencyNode]]) -> Optional[int]:
        """Return the index of the first pair that is still connected in the given graph, or None if there is none."""
        for index, (source, sink) in enumerate(pairs):
            if has_path(graph, source, sink):
                return index
        return None

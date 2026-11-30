"""Module for constructing the weighted dependency graph of the conditional out-of-SSA renaming."""

from typing import Dict, Iterator

from decompiler.pipeline.ssa.conditional_attribute_helper import ConditionalAttributeHelper, PhiPairs
from decompiler.pipeline.ssa.conditional_weights import ConditionalWeights
from decompiler.structures.graphs.cfg import ControlFlowGraph
from decompiler.structures.pseudo.expressions import Variable
from networkx import Graph

# A node of the dependency graph: the representative of the variables contracted into one node (VariableRenamer).
DependencyNode = Variable


def _collect_variables(cfg: ControlFlowGraph) -> Iterator[Variable]:
    """Yield all variables contained in the given control flow graph."""
    for instruction in cfg.instructions:
        for subexpression in instruction.subexpressions():
            if isinstance(subexpression, Variable):
                yield subexpression


def dependency_graph_from_cfg(
    cfg: ControlFlowGraph,
    weights: ConditionalWeights,
    phi_pairs: PhiPairs,
    node_contracted_to: Dict[Variable, Variable],
) -> Graph:
    """
    Construct the dependency graph of the given CFG, i.e. adds an edge between two variables if they depend on each other.

    The score of a candidate pair is the linear model of the weights applied to its feature vector.
    Pairs with score <= 0 get no edge. Pairs that may not share a name are separated later (VariableClassSplitter).
    Kept scores are raised to at least weights.min_kept_score (None: no lower bound). If a pair occurs several times, its edge keeps
    the highest score.
    The nodes are the contracted variables, i.e., the variables connected by Relations are one node; node_contracted_to maps every
    variable of the CFG (each is a node of the interference graph) to its node.
    """
    dependency_graph = Graph()
    for variable in _collect_variables(cfg):
        dependency_graph.add_node(node_contracted_to[variable])

    helper = ConditionalAttributeHelper(phi_pairs)
    for (variable_1, variable_2), vector in helper.iter_edge_data(cfg):
        score = weights.score(vector)
        if score <= 0:
            continue
        if weights.min_kept_score is not None:
            score = max(score, weights.min_kept_score)
        node_1, node_2 = node_contracted_to[variable_1], node_contracted_to[variable_2]
        if node_1 == node_2:
            continue  # already one node (contracted Relation), so the pair shares a name anyway
        if dependency_graph.has_edge(node_1, node_2):
            score = max(score, dependency_graph.edges[node_1, node_2]["score"])
        dependency_graph.add_edge(node_1, node_2, score=score)

    return dependency_graph

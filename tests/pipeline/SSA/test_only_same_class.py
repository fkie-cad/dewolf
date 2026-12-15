"""Tests for the interference graph that only contains the interferences between variables that can be in the same class."""

from typing import Callable, List, Tuple

import pytest
from decompiler.pipeline.ssa.outofssatranslation import OutOfSsaTranslation, SSAOptions
from decompiler.pipeline.ssa.phi_lifting import PhiFunctionLifter
from decompiler.pipeline.ssa.value_interferencegraph import ValueInterferenceGraph
from decompiler.structures.graphs.cfg import BasicBlock, ControlFlowGraph, FalseCase, TrueCase, UnconditionalEdge
from decompiler.structures.interferencegraph import InterferenceGraph, can_be_in_same_class, same_class_key
from decompiler.structures.pseudo import BinaryOperation, Condition, Constant, GlobalVariable, OperationType, Variable
from decompiler.structures.pseudo.instructions import Assignment, Branch, Phi, Relation, Return
from decompiler.structures.pseudo.typing import Integer

from tests.pipeline.SSA.test_out_of_ssa_all_modes import CASES
from tests.pipeline.SSA.utils_out_of_ssa_tests import decompiler_task, init_phi_functions_of_block

INT, CHAR, LONG = Integer.int32_t(), Integer.char(), Integer.int64_t()


def local(name: str, label: int, vartype=INT) -> Variable:
    return Variable(name, vartype, label)


def aliased(name: str, label: int, vartype=INT) -> Variable:
    return Variable(name, vartype, label, is_aliased=True)


def global_variable(name: str, label: int, vartype=INT, is_aliased: bool = True) -> GlobalVariable:
    return GlobalVariable(name, vartype, Constant(0, vartype), label, is_aliased=is_aliased)


def plus(first, second):
    return BinaryOperation(OperationType.plus, [first, second])


def mixed_classes() -> Tuple[ControlFlowGraph, List[Variable]]:
    """
    A loop with variables of many classes that are live at the same time: locals of different types, aliased variables of different
    names (with a Relation), globals and Phi-functions whose variables can not be in the same class (w#1 = phi(n#2, u#3)).
    n0: u#1 = a#0 + 1; m#1 = u#1; n#1 = a#0; n#2 -> n#1; c#1 = 1; g#1 = u#1; h#1 = 2; k#1 = a#0
    n1: u#2 = phi(u#1, u#3); m#2 = phi(m#1, m#3); w#1 = phi(n#2, u#3); c#2 = phi(c#1, c#3); k#2 = phi(k#1, u#3)
        u#3 = u#2 + m#2; m#3 = u#3; c#3 = c#2 + 1; l#1 = k#2 + u#3; if (u#3 < 10) n1 else n2
    n2: return u#2 + w#1 + c#2 + g#1 + h#1 + n#2 + m#2 + l#1 + b#0
    """
    a0, b0 = local("a", 0), local("b", 0, LONG)
    u1, u2, u3 = local("u", 1), local("u", 2), local("u", 3)
    m1, m2, m3 = aliased("m", 1), aliased("m", 2), aliased("m", 3)
    n1, n2 = aliased("n", 1), aliased("n", 2)
    k1, k2 = aliased("k", 1), aliased("k", 2)
    c1, c2, c3 = local("c", 1, CHAR), local("c", 2, CHAR), local("c", 3, CHAR)
    w1, l1 = local("w", 1), local("l", 1, LONG)
    g1, h1 = global_variable("g", 1), global_variable("h", 1, LONG, is_aliased=False)
    block_0 = BasicBlock(
        0,
        [
            Assignment(u1, plus(a0, Constant(1))),
            Assignment(m1, u1),
            Assignment(n1, a0),
            Relation(n2, n1),
            Assignment(c1, Constant(1, CHAR)),
            Assignment(g1, u1),
            Assignment(h1, Constant(2, LONG)),
            Assignment(k1, a0),
        ],
    )
    phis = [Phi(u2, [u1, u3]), Phi(m2, [m1, m3]), Phi(w1, [n2, u3]), Phi(c2, [c1, c3]), Phi(k2, [k1, u3])]
    block_1 = BasicBlock(
        1,
        phis
        + [
            Assignment(u3, plus(u2, m2)),
            Assignment(m3, u3),
            Assignment(c3, plus(c2, Constant(1, CHAR))),
            Assignment(l1, plus(k2, u3)),
            Branch(Condition(OperationType.less, [u3, Constant(10)])),
        ],
    )
    result = plus(plus(plus(plus(plus(plus(plus(plus(u2, w1), c2), g1), h1), n2), m2), l1), b0)
    block_2 = BasicBlock(2, [Return([result])])
    for phi, (first, second) in zip(phis, [(u1, u3), (m1, m3), (n2, u3), (c1, c3), (k1, u3)]):
        phi._origin_block = {block_0: first, block_1: second}
    cfg = ControlFlowGraph()
    cfg.add_nodes_from([block_0, block_1, block_2])
    cfg.add_edges_from([UnconditionalEdge(block_0, block_1), TrueCase(block_1, block_1), FalseCase(block_1, block_2)])
    return cfg, [local("a", 0), local("b", 0, LONG), local("p", 0, CHAR)]


def aliased_versions() -> Tuple[ControlFlowGraph, List[Variable]]:
    """
    Many versions of aliased variables of a few names that are live at the same time, as in large functions.
    n0: x#i = i for x in m, n, g (global) and i in 1..4; if (m#1 < n#1) n1 else n2
    n1: m#5 = m#4 + n#3; n2: m#6 = phi(m#4, m#5); return all of them
    """
    variables = {name: [aliased(name, label) for label in range(7)] for name in "mn"}
    variables["g"] = [global_variable("g", label) for label in range(7)]
    block_0 = BasicBlock(
        0,
        [Assignment(variables[name][label], Constant(label)) for label in range(1, 5) for name in "mng"]
        + [Branch(Condition(OperationType.less, [variables["m"][1], variables["n"][1]]))],
    )
    block_1 = BasicBlock(1, [Assignment(variables["m"][5], plus(variables["m"][4], variables["n"][3]))])
    phi = Phi(variables["m"][6], [variables["m"][4], variables["m"][5]])
    result = Constant(0)
    for name in "mng":
        for label in range(1, 5):
            result = plus(result, variables[name][label])
    block_2 = BasicBlock(2, [phi, Return([plus(result, variables["m"][6])])])
    phi._origin_block = {block_0: variables["m"][4], block_1: variables["m"][5]}
    cfg = ControlFlowGraph()
    cfg.add_nodes_from([block_0, block_1, block_2])
    cfg.add_edges_from([TrueCase(block_0, block_1), FalseCase(block_0, block_2), UnconditionalEdge(block_1, block_2)])
    return cfg, []


def copy_between_classes_on_back_edge() -> Tuple[ControlFlowGraph, List[Variable]]:
    """
    The copy k#2 = u#3 of the back-edge can not vanish, because k#2 and u#3 can not be in the same class, so phi lifting moves it before
    the branch, although k#2 and u#3 interfere. The copy u#2 = u#3 stays on the edge, because it vanishes.
    n0: k#1 = a#0; u#1 = a#0
    n1: k#2 = phi(k#1, u#3); u#2 = phi(u#1, u#3); u#3 = u#2 + 1; l#1 = k#2 + u#3; if (u#3 < 10) n1 else n2
    n2: return l#1
    """
    a0, k1, k2, l1 = local("a", 0), aliased("k", 1), aliased("k", 2), local("l", 1)
    u1, u2, u3 = local("u", 1), local("u", 2), local("u", 3)
    block_0 = BasicBlock(0, [Assignment(k1, a0), Assignment(u1, a0)])
    phis = [Phi(k2, [k1, u3]), Phi(u2, [u1, u3])]
    block_1 = BasicBlock(
        1,
        phis
        + [
            Assignment(u3, plus(u2, Constant(1))),
            Assignment(l1, plus(k2, u3)),
            Branch(Condition(OperationType.less, [u3, Constant(10)])),
        ],
    )
    block_2 = BasicBlock(2, [Return([l1])])
    for phi, first in zip(phis, [k1, u1]):
        phi._origin_block = {block_0: first, block_1: u3}
    cfg = ControlFlowGraph()
    cfg.add_nodes_from([block_0, block_1, block_2])
    cfg.add_edges_from([UnconditionalEdge(block_0, block_1), TrueCase(block_1, block_1), FalseCase(block_1, block_2)])
    return cfg, [a0]


def test_copy_between_classes_is_moved_before_branch():
    cfg, parameters = copy_between_classes_on_back_edge()
    graph = InterferenceGraph(cfg, parameters, only_same_class=True)
    PhiFunctionLifter(cfg, graph, init_phi_functions_of_block(cfg), move_copies_before_branch=True).lift()
    loop = next(block for block in cfg if block.address == 1)
    assert [str(instruction) for instruction in loop.instructions[-2:]] == ["k#2 = u#3", "if(u#3 < 0xa)"]


BUILDERS = {
    "mixed_classes": mixed_classes,
    "copy_between_classes_on_back_edge": copy_between_classes_on_back_edge,
    "aliased_versions": aliased_versions,
} | {name: case[0] for name, case in CASES.items()}


def assert_restriction_of(full: InterferenceGraph, restricted: InterferenceGraph) -> None:
    """The restricted graph has the same nodes and exactly the edges of the full graph between variables of the same class, in order."""
    assert restricted.only_same_class and not full.only_same_class
    assert list(restricted.nodes) == list(full.nodes)
    assert list(restricted.edges) == [
        (first, second) for first, second in full.edges if restricted._class_key(first) == restricted._class_key(second)
    ]


@pytest.mark.parametrize("builder", BUILDERS.values(), ids=BUILDERS.keys())
@pytest.mark.parametrize("graph_type", [InterferenceGraph, ValueInterferenceGraph])
def test_restricted_graph_is_full_graph_without_edges_between_classes(builder: Callable, graph_type: type):
    cfg, parameters = builder()
    full = graph_type(cfg, parameters)
    restricted = graph_type(cfg, parameters, only_same_class=True)
    assert_restriction_of(full, restricted)
    if graph_type is InterferenceGraph:
        assert list(restricted.edges) == [edge for edge in full.edges if can_be_in_same_class(*edge)]


@pytest.mark.parametrize("builder", [mixed_classes, aliased_versions])
def test_restricted_graph_omits_edges(builder: Callable):
    cfg, parameters = builder()
    full, restricted = InterferenceGraph(cfg, parameters), InterferenceGraph(cfg, parameters, only_same_class=True)
    assert restricted.number_of_edges() < full.number_of_edges()
    assert any(not can_be_in_same_class(*edge) for edge in full.edges)


@pytest.mark.parametrize("builder", BUILDERS.values(), ids=BUILDERS.keys())
@pytest.mark.parametrize("move_copies_before_branch", [False, True])
def test_restricted_graph_after_phi_lifting(builder: Callable, move_copies_before_branch: bool):
    """update_for_instruction_sequence adds the interferences of the lifted copies only within a class as well."""
    graphs = []
    for only_same_class in (False, True):
        cfg, parameters = builder()
        graph = InterferenceGraph(cfg, parameters, only_same_class=only_same_class)
        PhiFunctionLifter(cfg, graph, init_phi_functions_of_block(cfg), move_copies_before_branch).lift()
        graphs.append(graph)
    assert_restriction_of(*graphs)


def test_flag_is_kept_by_subgraph_and_copy():
    cfg, parameters = mixed_classes()
    restricted = InterferenceGraph(cfg, parameters, only_same_class=True)
    assert restricted.get_subgraph_of(list(restricted.nodes)).only_same_class
    assert restricted.copy().only_same_class
    assert not InterferenceGraph(cfg, parameters).get_subgraph_of(list(restricted.nodes)).only_same_class


def test_add_interferences_only_within_class():
    graph, x_1 = InterferenceGraph(only_same_class=True), local("x", 1)
    graph.add_interferences(x_1, [x_1, local("y", 1), local("z", 1, CHAR), aliased("x", 2)])
    assert set(graph.edges) == {(local("x", 1), local("y", 1))}


def test_contract_variables_of_different_classes():
    graph = InterferenceGraph(only_same_class=True)
    graph.add_nodes_from([aliased("m", 1), aliased("m", 2), aliased("n", 1)])
    with pytest.raises(ValueError):
        graph.contract_independent_set([aliased("m", 1), aliased("n", 1)])
    graph.contract_independent_set([aliased("m", 1), aliased("m", 2)])
    assert list(graph.nodes) == [aliased("m", 1), aliased("n", 1)]


@pytest.mark.parametrize(
    "first, second",
    [
        (local("x", 1), local("y", 2)),
        (local("x", 1), local("x", 2, CHAR)),
        (local("x", 1), aliased("x", 2)),
        (aliased("x", 1), aliased("x", 2, CHAR)),
        (aliased("x", 1), aliased("y", 1)),
        (global_variable("g", 1), global_variable("g", 2, CHAR)),
        (global_variable("g", 1), global_variable("h", 1)),
        (global_variable("g", 1), aliased("g", 1)),
        (global_variable("g", 1), global_variable("g", 1, is_aliased=False)),
        (global_variable("g", 1, is_aliased=False), global_variable("g", 2, is_aliased=False)),
        (global_variable("g", 1, is_aliased=False), global_variable("g", 2, CHAR, is_aliased=False)),
        (global_variable("g", 1, is_aliased=False), local("g", 2)),
    ],
)
def test_same_class_key_matches_criteria(first: Variable, second: Variable):
    """The criteria of can_be_in_same_class, written out, hold iff the keys are equal."""
    first_global, second_global = isinstance(first, GlobalVariable), isinstance(second, GlobalVariable)
    if first_global != second_global or (first_global and first.name != second.name) or first.is_aliased != second.is_aliased:
        expected = False
    elif first.is_aliased:
        expected = first.name == second.name
    else:
        expected = first.type == second.type
    assert can_be_in_same_class(first, second) == (same_class_key(first) == same_class_key(second)) == expected


def _renamed_cfg(builder: Callable, mode: SSAOptions) -> List[List[str]]:
    cfg, parameters = builder()
    OutOfSsaTranslation().run(decompiler_task(cfg, mode, parameters))
    return [[str(instruction) for instruction in block.instructions] for block in cfg.nodes]


@pytest.mark.parametrize("builder", BUILDERS.values(), ids=BUILDERS.keys())
@pytest.mark.parametrize("mode", list(SSAOptions), ids=lambda mode: mode.value)
def test_out_of_ssa_is_the_same_with_the_full_graph(builder: Callable, mode: SSAOptions, monkeypatch):
    """Every mode gives the same result as with the full interference graph."""
    restricted_result = _renamed_cfg(builder, mode)
    monkeypatch.setattr(InterferenceGraph, "only_same_class", property(lambda self: False, lambda self, value: None))
    assert _renamed_cfg(builder, mode) == restricted_result

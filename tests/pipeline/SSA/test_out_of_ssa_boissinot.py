"""Pytest for the Boissinot et al. Out of SSA."""

from collections import defaultdict

import pytest
from decompiler.pipeline.ssa.boissinot import Boissinot
from decompiler.pipeline.ssa.outofssatranslation import OutOfSsaTranslation
from decompiler.pipeline.ssa.parallel_spaces import COPY_SUFFIX, ParallelSpaces
from decompiler.pipeline.ssa.value_interferencegraph import ValueInterferenceGraph
from decompiler.structures.graphs.cfg import BasicBlock, ControlFlowGraph, FalseCase, TrueCase, UnconditionalEdge
from decompiler.structures.pseudo import (
    Assignment,
    BinaryOperation,
    Branch,
    Condition,
    Constant,
    GlobalVariable,
    Integer,
    OperationType,
    Phi,
    Relation,
    Return,
    Variable,
    VariableProvenance,
)

from tests.pipeline.SSA.utils_out_of_ssa_tests import decompiler_task


def test_parameter_class_keeps_parameter_name():
    """The variable class containing a function parameter must be renamed to the parameter name.
    Each class was returned once per member, so it was renamed several times and ended up as a__4 instead of a.
    +------------------+     +------------------+
    |        0.        |     |        0.        |
    +------------------+     +------------------+
      |                        |
      v                        v
    +------------------+     +------------------+
    |        1.        |     |        1.        |
    | a#1 = ϕ(a#0,a#2) |     | a = a + 1        |
    | a#2 = a#1 + 1    |     | if(a < 10)       |
    | if(a#2 < 10)     |     +------------------+
    +------------------+       |
      |                        v
      v                      +------------------+
    +------------------+     |        2.        |
    |        2.        |     | return a         |
    | return a#2       |     +------------------+
    +------------------+
    """

    def var(label=None):
        return Variable("a", Integer.int32_t(), ssa_label=label)

    cfg = ControlFlowGraph()
    n0 = BasicBlock(0, [])
    n1 = BasicBlock(
        1,
        [
            Phi(var(1), [var(0), var(2)]),
            Assignment(var(2), BinaryOperation(OperationType.plus, [var(1), Constant(1)])),
            Branch(Condition(OperationType.less, [var(2), Constant(10)])),
        ],
    )
    n2 = BasicBlock(2, [Return([var(2)])])
    n1.instructions[0]._origin_block = {n0: var(0), n1: var(2)}
    cfg.add_nodes_from([n0, n1, n2])
    cfg.add_edges_from([UnconditionalEdge(n0, n1), TrueCase(n1, n1), FalseCase(n1, n2)])

    OutOfSsaTranslation().run(decompiler_task(cfg, "boissinot", [var(0)]))

    assert n0.instructions == []
    assert n1.instructions == [
        Assignment(var(), BinaryOperation(OperationType.plus, [var(), Constant(1)])),
        Branch(Condition(OperationType.less, [var(), Constant(10)])),
    ]
    assert n2.instructions == [Return([var()])]


def test_parameter_class_name_not_taken_by_other_class():
    """The class containing a parameter must get the parameter name even if another class with the same variable name comes first.
    Names were handed out first-come, so the loop class took a and the parameter class became a__0, which is never defined.
    +------------------+     +------------------+
    |        0.        |     |        0.        |
    | a#1 = 5          |     | var_0 = 5        |
    +------------------+     +------------------+
      |                        |
      v                        v
    +------------------+     +------------------+
    |        1.        |     |        1.        |
    | a#2 = ϕ(a#1,a#3) |     | var_0 = var_0 + a|
    | a#3 = a#2 + a#0  |     | if(var_0 < 10)   |
    | if(a#3 < 10)     |     +------------------+
    +------------------+       |
      |                        v
      v                      +------------------+
    +------------------+     |        2.        |
    |        2.        |     | return var_0 + a |
    | return a#3 + a#0 |     +------------------+
    +------------------+
    """

    def var(label=None, name="a"):
        return Variable(name, Integer.int32_t(), ssa_label=label)

    cfg = ControlFlowGraph()
    n0 = BasicBlock(0, [Assignment(var(1), Constant(5))])
    n1 = BasicBlock(
        1,
        [
            Phi(var(2), [var(1), var(3)]),
            Assignment(var(3), BinaryOperation(OperationType.plus, [var(2), var(0)])),
            Branch(Condition(OperationType.less, [var(3), Constant(10)])),
        ],
    )
    n2 = BasicBlock(2, [Return([BinaryOperation(OperationType.plus, [var(3), var(0)])])])
    n1.instructions[0]._origin_block = {n0: var(1), n1: var(3)}
    cfg.add_nodes_from([n0, n1, n2])
    cfg.add_edges_from([UnconditionalEdge(n0, n1), TrueCase(n1, n1), FalseCase(n1, n2)])

    OutOfSsaTranslation().run(decompiler_task(cfg, "boissinot", [var(0)]))

    loop = var(name="var_0")
    assert n0.instructions == [Assignment(loop, Constant(5))]
    assert n1.instructions == [
        Assignment(loop, BinaryOperation(OperationType.plus, [loop, var()])),
        Branch(Condition(OperationType.less, [loop, Constant(10)])),
    ]
    assert n2.instructions == [Return([BinaryOperation(OperationType.plus, [loop, var()])])]


def test_errors_are_not_swallowed(monkeypatch):
    """Errors in a translation step must propagate, perform() used to print them and leave the CFG half translated."""

    def var(label=None):
        return Variable("a", Integer.int32_t(), ssa_label=label)

    cfg = ControlFlowGraph()
    n0 = BasicBlock(0, [])
    n1 = BasicBlock(
        1,
        [
            Phi(var(1), [var(0), var(2)]),
            Assignment(var(2), BinaryOperation(OperationType.plus, [var(1), Constant(1)])),
            Branch(Condition(OperationType.less, [var(2), Constant(10)])),
        ],
    )
    n2 = BasicBlock(2, [Return([var(2)])])
    n1.instructions[0]._origin_block = {n0: var(0), n1: var(2)}
    cfg.add_nodes_from([n0, n1, n2])
    cfg.add_edges_from([UnconditionalEdge(n0, n1), TrueCase(n1, n1), FalseCase(n1, n2)])

    def fail(self):
        raise RuntimeError("step failed")

    monkeypatch.setattr(Boissinot, "_coalesce_and_rename", fail)

    with pytest.raises(RuntimeError, match="step failed"):
        OutOfSsaTranslation().run(decompiler_task(cfg, "boissinot", [var(0)]))


def test_parallel_copy_destinations_interfere():
    """The phi arguments are live-out of their predecessor as in the paper, so the copies of one parallel copy interfere.
    +------------------+
    |        0.        |
    | x#0 = 0x1        |
    | y#0 = 0x2        |
    +------------------+
      |
      v
    +------------------+  true
    |        1.        | -----+
    | x#1 = ϕ(x#0,y#1) |      |
    | y#1 = ϕ(y#0,x#1) |      |
    | if(x#1 < 0xa)    | <----+
    +------------------+
      | false
      v
    +------------------+
    |        2.        |
    | return x#1 - y#1 |
    +------------------+
    """

    def var(name, label=None):
        return Variable(name, Integer.int32_t(), ssa_label=label)

    cfg = ControlFlowGraph()
    n0 = BasicBlock(0, [Assignment(var("x", 0), Constant(1)), Assignment(var("y", 0), Constant(2))])
    n1 = BasicBlock(
        1,
        [
            Phi(var("x", 1), [var("x", 0), var("y", 1)]),
            Phi(var("y", 1), [var("y", 0), var("x", 1)]),
            Branch(Condition(OperationType.less, [var("x", 1), Constant(10)])),
        ],
    )
    n2 = BasicBlock(2, [Return([BinaryOperation(OperationType.minus, [var("x", 1), var("y", 1)])])])
    n1.instructions[0]._origin_block = {n0: var("x", 0), n1: var("y", 1)}
    n1.instructions[1]._origin_block = {n0: var("y", 0), n1: var("x", 1)}
    cfg.add_nodes_from([n0, n1, n2])
    cfg.add_edges_from([UnconditionalEdge(n0, n1), TrueCase(n1, n1), FalseCase(n1, n2)])

    task = decompiler_task(cfg, "boissinot", [])
    boissinot = Boissinot(task, defaultdict(list, {n1: n1.instructions[:2]}))
    boissinot._to_cssa()
    boissinot._build_interference_graph()

    spaces = boissinot._parallel_spaces._block_spaces_of
    latch_address = 1  # no edge is split, the copies of the back edge are at the end of block 1, before its branch
    graph = boissinot._interference_graph
    for address in (0, latch_address):
        destinations = [assignment.destination for assignment in spaces[address].end_of_block_assigns]
        assert len(destinations) == 2 and graph.are_interfering(*destinations)
    latch_destinations = [assignment.destination for assignment in spaces[latch_address].end_of_block_assigns]
    assert not graph.are_interfering(latch_destinations[0], var("x", 0))
    assert not graph.are_interfering(latch_destinations[1], var("y", 0))


@pytest.mark.parametrize("parallel", [True, False])
def test_parallel_copy_is_one_step(parallel):
    """
    The copies of a parallel copy read all sources before they write any destination: s#1 = 1; s#2 = 2; (d#1, d#2) = (s#1, s#2);
    return d#1 + d#2. In the parallel copy, s#2 dies when d#1 is defined, so they do not interfere. One after the other, s#2 is still
    live at the definition of d#1.
    """

    def var(name, label):
        return Variable(name, Integer.int32_t(), ssa_label=label)

    s1, s2, d1, d2 = var("s", 1), var("s", 2), var("d", 1), var("d", 2)
    copies = [Assignment(d1, s1), Assignment(d2, s2)]
    instructions = [Assignment(s1, Constant(1)), Assignment(s2, Constant(2)), *copies]
    instructions.append(Return([BinaryOperation(OperationType.plus, [d1, d2])]))
    cfg = ControlFlowGraph()
    n0, n1 = BasicBlock(0, []), BasicBlock(1, instructions)  # the dominator tree of a single block is empty, the value classes need two
    cfg.add_nodes_from([n0, n1])
    cfg.add_edge(UnconditionalEdge(n0, n1))

    graph = ValueInterferenceGraph(cfg, only_same_class=True, parallel_copies=[copies] if parallel else None)

    assert graph.are_interfering(d1, d2)
    assert not graph.are_interfering(d2, s1)
    assert graph.are_interfering(d1, s2) is not parallel


def _parameter(name: str) -> Variable:
    return Variable(name, Integer.int32_t(), ssa_label=0)


def _global_phi_cfg():
    """The CFG of test_copy_of_global_phi_is_not_inserted_before_a_branch and its blocks 0 to 4."""

    def glob(label):
        return GlobalVariable("g", Integer.int32_t(), Constant(0), ssa_label=label)

    cfg = ControlFlowGraph()
    n0 = BasicBlock(0, [Assignment(glob(1), _parameter("q")), Branch(Condition(OperationType.less, [_parameter("p"), Constant(3)]))])
    n1 = BasicBlock(1, [])
    n2 = BasicBlock(2, [Branch(Condition(OperationType.less, [_parameter("p"), Constant(5)]))])
    phi = Phi(glob(2), [glob(1), Constant(7)])
    n3 = BasicBlock(3, [phi, Return([glob(2)])])
    n4 = BasicBlock(4, [Return([glob(1)])])
    phi._origin_block = {n1: glob(1), n2: Constant(7)}
    cfg.add_nodes_from([n0, n1, n2, n3, n4])
    cfg.add_edges_from([TrueCase(n0, n1), FalseCase(n0, n2), UnconditionalEdge(n1, n3), TrueCase(n2, n3), FalseCase(n2, n4)])
    return cfg, (n0, n1, n2, n3, n4)


def test_copy_of_global_phi_is_not_inserted_before_a_branch():
    """
    All classes of a global variable get its name, so the copy g = 7 must not be executed on the edge to block 4, where g#1 is returned.
    +---------------------+
    |         0.          |
    | g#1 = q#0           |
    | if(p#0 < 0x3)       |
    +---------------------+
      | true         | false
      v              v
    +--------+     +---------------+  false  +-------------+
    |   1.   |     |      2.       | ------> |     4.      |
    +--------+     | if(p#0 < 0x5) |         | return g#1  |
      |            +---------------+         +-------------+
      v              | true
    +-------------------------+
    |           3.            |
    | g#2 = ϕ(g#1,0x7)        |
    | return g#2              |
    +-------------------------+
    """

    cfg, (n0, n1, n2, n3, n4) = _global_phi_cfg()
    OutOfSsaTranslation().run(decompiler_task(cfg, "boissinot", [_parameter("p"), _parameter("q")]))

    assert n2.instructions == [Branch(Condition(OperationType.less, [Variable("p", Integer.int32_t()), Constant(5)]))]
    (new_block,) = [node for node in cfg.nodes if node not in (n0, n1, n2, n3, n4)]
    assert [str(instruction) for instruction in new_block.instructions] == ["g = 0x7"]
    assert set(cfg.get_successors(n2)) == {new_block, n4}


def test_unreachable_predecessor():
    """A phi argument that comes from a block unreachable from the root must not break the search for back edges.
    +------------------+
    |        0.        |
    | x#1 = a#0        |
    +------------------+      +---------------------+
      |                       |         9.          |
      |                       +---------------------+
      |                         |
      v                         v
    +---------------------------------+  true
    |               1.                | -----+
    | x#2 = ϕ(x#1,x#3,0x5)            |      |
    | x#3 = x#2 + 0x1                 |      |
    | if(x#3 < 0x5)                   | <----+
    +---------------------------------+
      | false
      v
    +------------------+
    |        2.        |
    | return x#2       |
    +------------------+
    The immediate dominators have no entry for block 9, so looking up its dominator raised a KeyError.
    """

    def var(name, label=None):
        return Variable(name, Integer.int32_t(), ssa_label=label)

    cfg = ControlFlowGraph()
    n0 = BasicBlock(0, [Assignment(var("x", 1), var("a", 0))])
    n9 = BasicBlock(9, [])
    phi = Phi(var("x", 2), [var("x", 1), var("x", 3), Constant(5)])
    n1 = BasicBlock(
        1,
        [
            phi,
            Assignment(var("x", 3), BinaryOperation(OperationType.plus, [var("x", 2), Constant(1)])),
            Branch(Condition(OperationType.less, [var("x", 3), Constant(5)])),
        ],
    )
    n2 = BasicBlock(2, [Return([var("x", 2)])])
    phi._origin_block = {n0: var("x", 1), n1: var("x", 3), n9: Constant(5)}
    cfg.add_nodes_from([n0, n1, n2, n9])
    cfg.root = n0
    cfg.add_edges_from([UnconditionalEdge(n0, n1), TrueCase(n1, n1), FalseCase(n1, n2), UnconditionalEdge(n9, n1)])

    OutOfSsaTranslation().run(decompiler_task(cfg, "boissinot", [var("a", 0)]))

    # no edge is split: the copy of the back edge is in block 1, before its branch
    assert set(cfg.nodes) == {n0, n1, n2, n9}
    assert n0.instructions == []
    assert n1.instructions == [
        Assignment(var("var_0"), var("a")),
        Assignment(var("a"), BinaryOperation(OperationType.plus, [var("var_0"), Constant(1)])),
        Branch(Condition(OperationType.less, [var("a"), Constant(5)])),
    ]
    assert n2.instructions == [Return([var("var_0")])]
    assert n9.instructions == [Assignment(var("a"), Constant(5))]


def _loop_depths_of(cfg):
    """Returns the loop nesting depths that Boissinot computes for the given cfg."""
    boissinot = Boissinot(decompiler_task(cfg, "boissinot", []), defaultdict(list))
    boissinot._cfg_copy = cfg
    return boissinot._loop_depths(), boissinot._get_basic_blocks_by_loop_depth()


def test_loop_depth_self_loop_ignores_blocks_before_the_loop():
    """B0 -> B1 -> B2 -> B3 where B2 loops on itself, only B2 is in a loop."""
    cfg = ControlFlowGraph()
    n0, n1, n2, n3 = (BasicBlock(i, []) for i in range(4))
    cfg.add_nodes_from([n0, n1, n2, n3])
    cfg.add_edges_from([UnconditionalEdge(n0, n1), UnconditionalEdge(n1, n2), TrueCase(n2, n2), FalseCase(n2, n3)])

    depths, order = _loop_depths_of(cfg)

    assert depths == {n0: 0, n1: 0, n2: 1, n3: 0}
    assert order == [n2, n0, n1, n3]


def test_loop_depth_several_back_edges_count_once():
    """The loop header B1 has two back edges (one from a continue), the loop body is at depth 1 not 2.
    B0 -> B1 -> B2 -> B3 -> B1, B2 -> B1, B1 -> B4
    """
    cfg = ControlFlowGraph()
    n0, n1, n2, n3, n4 = (BasicBlock(i, []) for i in range(5))
    cfg.add_nodes_from([n0, n1, n2, n3, n4])
    cfg.add_edges_from(
        [
            UnconditionalEdge(n0, n1),
            TrueCase(n1, n2),
            FalseCase(n1, n4),
            TrueCase(n2, n1),
            FalseCase(n2, n3),
            UnconditionalEdge(n3, n1),
        ]
    )

    depths, _ = _loop_depths_of(cfg)

    assert depths == {n0: 0, n1: 1, n2: 1, n3: 1, n4: 0}


def test_loop_depth_nested_loops():
    """The inner loop B2 -> B3 -> B2 lies in the outer loop B1 -> B2 -> B3 -> B4 -> B1, so B2 and B3 are at depth 2."""
    cfg = ControlFlowGraph()
    n0, n1, n2, n3, n4, n5 = (BasicBlock(i, []) for i in range(6))
    cfg.add_nodes_from([n0, n1, n2, n3, n4, n5])
    cfg.add_edges_from(
        [
            UnconditionalEdge(n0, n1),
            TrueCase(n1, n2),
            FalseCase(n1, n5),
            UnconditionalEdge(n2, n3),
            TrueCase(n3, n2),
            FalseCase(n3, n4),
            UnconditionalEdge(n4, n1),
        ]
    )

    depths, order = _loop_depths_of(cfg)

    assert depths == {n0: 0, n1: 1, n2: 2, n3: 2, n4: 1, n5: 0}
    assert order[:2] == [n2, n3]


def _copy_sharing_classes(second_use_after_b_dies):
    """Returns the variable classes after only the copy sharing pass, for a block with the copies b = a and c = a of the parameter a.
    Each variable starts in its own class, so the copies are not coalesced with a, and only the copy sharing pass can merge b and c.
    """

    def var(name):
        return Variable(name, Integer.int32_t(), ssa_label=0)

    a, b, c, d = var("a"), var("b"), var("c"), var("d")
    if second_use_after_b_dies:  # b = a; d = b + 1; c = a; return c + d
        instructions = [
            Assignment(b, a),
            Assignment(d, BinaryOperation(OperationType.plus, [b, Constant(1)])),
            Assignment(c, a),
            Return([BinaryOperation(OperationType.plus, [c, d])]),
        ]
    else:  # b = a; c = a; return b + c
        instructions = [
            Assignment(b, a),
            Assignment(c, a),
            Return([BinaryOperation(OperationType.plus, [b, c])]),
        ]
    cfg = ControlFlowGraph()
    n0, n1 = BasicBlock(0, []), BasicBlock(1, instructions)  # the dominator tree of a single block is empty, the value classes need two
    cfg.add_nodes_from([n0, n1])
    cfg.add_edge(UnconditionalEdge(n0, n1))

    boissinot = Boissinot(decompiler_task(cfg, "boissinot", [a]), defaultdict(list))
    boissinot._to_cssa()
    boissinot._build_interference_graph()
    classes = boissinot._get_classes_of_interference_graph()
    boissinot._share_copies(classes, boissinot._get_basic_blocks_by_loop_depth())
    return {v.name: set(classes[v]) for v in (a, b, c)}, var


def test_copy_sharing_merges_copies_with_intersecting_live_ranges_inside_a_block():
    """b = a; c = a; return b + c. b and c are live at the same time, but neither is live-out of a block, so the copy sharing pass must merge them."""
    classes, var = _copy_sharing_classes(second_use_after_b_dies=False)

    assert classes["b"] == classes["c"] == {var("b"), var("c")}
    assert classes["a"] == {var("a")}


def test_copy_sharing_keeps_copies_with_disjoint_live_ranges_apart():
    """b = a; d = b + 1; c = a; return c + d. b is dead when c is defined, so the live ranges of b and c do not intersect."""
    classes, var = _copy_sharing_classes(second_use_after_b_dies=True)

    assert classes["b"] == {var("b")}
    assert classes["c"] == {var("c")}


def test_copy_sharing_removes_the_redundant_copy(monkeypatch):
    """b = a; c = a; return b + c. Copy sharing gives b and c one name, so c = a is redundant and removed (Sec. III-B).
    Normal coalescing is switched off, so that a does not take over b and c."""

    def var(name, label=None):
        return Variable(name, Integer.int32_t(), ssa_label=label)

    a, b, c = var("a", 0), var("b", 0), var("c", 0)
    cfg = ControlFlowGraph()
    n0 = BasicBlock(0, [])
    n1 = BasicBlock(1, [Assignment(b, a), Assignment(c, a), Return([BinaryOperation(OperationType.plus, [b, c])])])
    cfg.add_nodes_from([n0, n1])
    cfg.add_edge(UnconditionalEdge(n0, n1))
    monkeypatch.setattr(Boissinot, "_merge_classes_of_copies", lambda self, variable_classes, basic_blocks: None)

    Boissinot(decompiler_task(cfg, "boissinot", [a]), defaultdict(list)).perform()

    assert n1.instructions == [
        Assignment(var("var_0"), var("a")),
        Return([BinaryOperation(OperationType.plus, [var("var_0"), var("var_0")])]),
    ]


def test_copy_sharing_needs_the_same_value():
    """b = a#1; c = a#2 copy two different values. Even if b and c were in one class and b were live at c, c = a#2 is not redundant:
    copy sharing groups the copies by the class of the copied variable, which may contain variables of different values."""

    def var(name, label):
        return Variable(name, Integer.int32_t(), ssa_label=label)

    a1, a2, b, c = var("a", 1), var("a", 2), var("b", 0), var("c", 0)
    copy_b, copy_c = Assignment(b, a1), Assignment(c, a2)
    instructions = [Assignment(a1, Constant(1)), Assignment(a2, Constant(2)), copy_b, copy_c]
    instructions.append(Return([BinaryOperation(OperationType.plus, [b, c])]))
    cfg = ControlFlowGraph()
    n0, n1 = BasicBlock(0, []), BasicBlock(1, instructions)  # the dominator tree of a single block is empty, the value classes need two
    cfg.add_nodes_from([n0, n1])
    cfg.add_edge(UnconditionalEdge(n0, n1))
    boissinot = Boissinot(decompiler_task(cfg, "boissinot", []), defaultdict(list))
    boissinot._to_cssa()
    boissinot._build_interference_graph()
    boissinot._copy_defining = {b: copy_b, c: copy_c}
    one_class = [b, c]

    assert not boissinot._share_copy(defaultdict(list, {b: one_class, c: one_class}), c, b, defaultdict(set, {c: {b}}))
    assert boissinot._redundant_copies == {}


def test_temporary_of_copy_cycle_avoids_used_names():
    """The swap x, y = y, x needs a temporary. Its default name x__copy__ is already used, so it gets a number."""
    x, y = Variable("x", Integer.int32_t()), Variable("y", Integer.int32_t())
    used = Variable(f"x{COPY_SUFFIX}", Integer.int32_t())
    block = BasicBlock(0, [Assignment(used, Constant(1)), Return([used])])
    cfg = ControlFlowGraph()
    cfg.add_node(block)
    spaces = ParallelSpaces({})
    spaces.add_end_of_block_assign(0, Assignment(y, x))
    spaces.add_end_of_block_assign(0, Assignment(x, y))  # the cycle is broken at the last destination, x

    spaces.sequentialize(cfg)
    spaces.insert_into_cfg(cfg)

    temporary = Variable(f"x{COPY_SUFFIX}1", Integer.int32_t())
    assert [str(instruction) for instruction in block.instructions[2:]] == [f"{temporary} = x", "x = y", f"y = {temporary}"]


def _task_with_unused_parameter():
    """The parameter v is unused, only its later copy v#3 is defined: v#3 = u#0 + 1; return v#3"""
    v3, u0 = Variable("v", Integer.int32_t(), ssa_label=3), Variable("u", Integer.int32_t(), ssa_label=0)
    block = BasicBlock(0, [Assignment(v3, BinaryOperation(OperationType.plus, [u0, Constant(1)])), Return([v3])])
    cfg = ControlFlowGraph()
    cfg.add_node(block)
    parameters = [Variable("v", Integer.int32_t(), ssa_label=0), Variable("u", Integer.int32_t(), ssa_label=0)]
    return decompiler_task(cfg, "boissinot", parameters), block


def test_defined_copy_of_unused_parameter_is_not_the_parameter():
    """The parameter v is its entry copy v#0, so the defined copy v#3 must not get the parameter name v."""
    task, block = _task_with_unused_parameter()

    OutOfSsaTranslation().run(task)

    assert [str(instruction) for instruction in block.instructions] == ["var_0 = u + 0x1", "return var_0"]


def test_classes_are_named_var_i_except_global_and_parameter():
    """
    x#1 = a#0 + 1; var_0#1 = x#1; y#2 = var_0#1 + 2; return x#1 + y#2
    The global variable var_0 and the parameter a keep their names, every other class gets the name var_i, skipping var_0.
    """
    x1, y2 = Variable("x", Integer.int32_t(), ssa_label=1), Variable("y", Integer.int32_t(), ssa_label=2)
    a0 = Variable("a", Integer.int32_t(), ssa_label=0)
    g1 = GlobalVariable("var_0", Integer.int32_t(), Constant(0, Integer.int32_t()), ssa_label=1)
    block = BasicBlock(
        0,
        [
            Assignment(x1, BinaryOperation(OperationType.plus, [a0, Constant(1, Integer.int32_t())])),
            Assignment(g1, x1),
            Assignment(y2, BinaryOperation(OperationType.plus, [g1, Constant(2, Integer.int32_t())])),
            Return([BinaryOperation(OperationType.plus, [x1, y2])]),
        ],
    )
    cfg = ControlFlowGraph()
    cfg.add_node(block)

    OutOfSsaTranslation().run(decompiler_task(cfg, "boissinot", [Variable("a", Integer.int32_t(), ssa_label=0)]))

    assert [str(instruction) for instruction in block.instructions] == [
        "var_1 = a + 0x1",
        "var_0 = var_1",
        "var_2 = var_0 + 0x2",
        "return var_1 + var_2",
    ]
    assert isinstance(block.instructions[1].destination, GlobalVariable)


def test_unused_parameter_interferes_with_other_parameters():
    """The entry copy of the unused parameter v is defined at function entry, so it interferes with the parameter u."""
    task, _ = _task_with_unused_parameter()
    v0, v3, u0 = (Variable(name, Integer.int32_t(), ssa_label=label) for name, label in (("v", 0), ("v", 3), ("u", 0)))

    interference_graph = ValueInterferenceGraph(task.graph, task.function_parameters)

    assert interference_graph.are_interfering(v0, u0)
    assert not interference_graph.are_interfering(v3, u0)


@pytest.mark.parametrize("global_destination", [False, True])
def test_phi_copies_keep_provenance_of_phi_destination(global_destination):
    """The copies of the Phi arguments and of the Phi destination hold the value of the destination, so they keep its provenance,
    like its name, type and tags. Global variables stay globals and keep their provenance, too.
    0: x#0 = 1 -> 1 ; 1: x#1 = phi(x#0, x#2); x#2 = x#1 + 1; if (x#2 < 10) -> 1 else 2 ; 2: return x#2
    """
    provenance = VariableProvenance(source_name="x", source_id=1)

    def var(label):
        if global_destination:
            return GlobalVariable("x", Integer.int32_t(), Constant(0), ssa_label=label, provenance=provenance)
        return Variable("x", Integer.int32_t(), ssa_label=label, provenance=provenance)

    n0 = BasicBlock(0, [Assignment(var(0), Constant(1))])
    phi = Phi(var(1), [var(0), var(2)])
    n1 = BasicBlock(
        1,
        [
            phi,
            Assignment(var(2), BinaryOperation(OperationType.plus, [var(1), Constant(1)])),
            Branch(Condition(OperationType.less, [var(2), Constant(10)])),
        ],
    )
    n2 = BasicBlock(2, [Return([var(2)])])
    phi._origin_block = {n0: var(0), n1: var(2)}
    cfg = ControlFlowGraph()
    cfg.add_nodes_from([n0, n1, n2])
    cfg.add_edges_from([UnconditionalEdge(n0, n1), TrueCase(n1, n1), FalseCase(n1, n2)])

    boissinot = Boissinot(decompiler_task(cfg, "boissinot", []), defaultdict(list, {n1: [phi]}))
    boissinot._to_cssa()

    copies = [phi.destination] + list(phi.origin_block.values())
    assert len(copies) == 3 and all(copy.ssa_label not in (0, 1, 2) for copy in copies)
    for copy in copies:
        assert isinstance(copy, GlobalVariable) == global_destination
        assert copy.provenance is provenance


def test_temporary_of_copy_cycle_keeps_provenance():
    """The swap x, y = y, x needs a temporary, which saves the value of x and so denotes the source variable x."""
    x_provenance, y_provenance = VariableProvenance(source_name="x", source_id=1), VariableProvenance(source_name="y", source_id=2)
    x, y = Variable("x", Integer.int32_t(), provenance=x_provenance), Variable("y", Integer.int32_t(), provenance=y_provenance)
    block = BasicBlock(0, [Return([x])])
    cfg = ControlFlowGraph()
    cfg.add_node(block)
    spaces = ParallelSpaces({})
    spaces.add_end_of_block_assign(0, Assignment(y, x))
    spaces.add_end_of_block_assign(0, Assignment(x, y))  # the cycle is broken at the last destination, x

    spaces.sequentialize(cfg)
    spaces.insert_into_cfg(cfg)

    save = next(i for i in block.instructions if isinstance(i, Assignment) and i.destination.name.endswith(COPY_SUFFIX))
    assert save.value == x
    assert save.destination.provenance is x_provenance

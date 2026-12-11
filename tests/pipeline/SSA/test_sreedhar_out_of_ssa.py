"""Regression tests for the Sreedhar out-of-SSA translation."""

from decompiler.pipeline.ssa.outofssatranslation import OutOfSsaTranslation, SSAOptions
from decompiler.pipeline.ssa.sreedhar_out_of_ssa import ConstantLifter, PhiCongruenceClass, PhiCongruenceMap, SreedharOutOfSSA
from decompiler.structures.graphs.branches import FalseCase, TrueCase, UnconditionalEdge
from decompiler.structures.graphs.cfg import BasicBlock, ControlFlowGraph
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
    Return,
    Variable,
    VariableProvenance,
)

from tests.pipeline.SSA.utils_out_of_ssa_tests import decompiler_task

INT = Integer.int32_t()


def _var(name: str, label: int) -> Variable:
    return Variable(name, INT, ssa_label=label)


def _phi(destination: Variable, origins: list) -> Phi:
    phi = Phi(destination, [value for _, value in origins])
    phi.update_phi_function({block: value for block, value in origins})
    return phi


def _cfg_with_copy_into_predecessor_ending_in_branch() -> tuple[ControlFlowGraph, list[Variable]]:
    """
    0: c#1 = p + 0; x#1 = q + 1; if (r < 5) -> 1 else 2
    1: if (c#1 == 0) -> 3 else 4
    2: -> 3
    3: y#1 = phi(x#1 from 1, c#1 from 2); return y#1
    4: return 7
    """
    p, q, r = _var("p", 0), _var("q", 0), _var("r", 0)
    c1, x1, y1 = _var("c", 1), _var("x", 1), _var("y", 1)
    blocks = [BasicBlock(i, []) for i in range(5)]
    blocks[0].instructions = [
        Assignment(c1, BinaryOperation(OperationType.plus, [p, Constant(0, INT)])),
        Assignment(x1, BinaryOperation(OperationType.plus, [q, Constant(1, INT)])),
        Branch(Condition(OperationType.less, [r, Constant(5, INT)])),
    ]
    blocks[1].instructions = [Branch(Condition(OperationType.equal, [c1, Constant(0, INT)]))]
    blocks[3].instructions = [_phi(y1, [(blocks[1], x1), (blocks[2], c1)]), Return([y1])]
    blocks[4].instructions = [Return([Constant(7, INT)])]
    cfg = ControlFlowGraph()
    cfg.add_nodes_from(blocks)
    cfg.add_edges_from(
        [
            TrueCase(blocks[0], blocks[1]),
            FalseCase(blocks[0], blocks[2]),
            TrueCase(blocks[1], blocks[3]),
            FalseCase(blocks[1], blocks[4]),
            UnconditionalEdge(blocks[2], blocks[3]),
        ]
    )
    cfg.root = blocks[0]
    return cfg, [p, q, r]


def test_copy_into_predecessor_with_successor_without_phis():
    """The copy for x#1 goes into block 1, whose successor 4 has no Phi; looking that block up must not change the
    Phi map while it is iterated (RuntimeError: dictionary changed size during iteration).
    """
    cfg, parameters = _cfg_with_copy_into_predecessor_ending_in_branch()

    OutOfSsaTranslation().run(decompiler_task(cfg, SSAOptions.sreedhar, parameters))

    assert not any(isinstance(instruction, Phi) for instruction in cfg.instructions)


def test_copy_before_branch_does_not_overwrite_branch_operand():
    """The copy for x#1 is placed before the branch in block 1, which reads c#1. Interference only used LiveOut of
    block 1, which lacks c#1, so c and the copy target were coalesced and the copy overwrote c before the branch.
    """
    cfg, parameters = _cfg_with_copy_into_predecessor_ending_in_branch()
    block_0, block_1 = (next(node for node in cfg.nodes if node.name == name) for name in (0, 1))

    OutOfSsaTranslation().run(decompiler_task(cfg, SSAOptions.sreedhar, parameters))

    *copies, branch = block_1.instructions
    assert isinstance(branch, Branch)
    assert not any(set(copy.definitions) & set(branch.requirements) for copy in copies)
    assert block_0.instructions[0].destination in branch.requirements


def _cfg_with_equal_constants_in_phi(copy_phi: bool) -> ControlFlowGraph:
    """
    0: if (p < 1) -> 1 else 5 ; 5: if (q < 1) -> 2 else 4
    1: -> 3 ; 2: -> 3 ; 4: y#1 = q + 10 -> 3
    3: x#1 = phi(c from 1, c from 2, y#1 from 4); return x#1   (c is one Constant object)
    """
    p, q, x1, y1 = _var("p", 0), _var("q", 0), _var("x", 1), _var("y", 1)
    c = Constant(4, INT)
    blocks = {i: BasicBlock(i, []) for i in (0, 5, 1, 2, 4, 3)}
    blocks[0].instructions = [Branch(Condition(OperationType.less, [p, Constant(1, INT)]))]
    blocks[5].instructions = [Branch(Condition(OperationType.less, [q, Constant(1, INT)]))]
    blocks[4].instructions = [Assignment(y1, BinaryOperation(OperationType.plus, [q, Constant(10, INT)]))]
    phi = _phi(x1, [(blocks[1], c), (blocks[2], c), (blocks[4], y1)])
    blocks[3].instructions = [phi.copy() if copy_phi else phi, Return([x1])]
    cfg = ControlFlowGraph()
    cfg.add_nodes_from(blocks.values())
    cfg.add_edges_from(
        [
            TrueCase(blocks[0], blocks[1]),
            FalseCase(blocks[0], blocks[5]),
            TrueCase(blocks[5], blocks[2]),
            FalseCase(blocks[5], blocks[4]),
            UnconditionalEdge(blocks[1], blocks[3]),
            UnconditionalEdge(blocks[2], blocks[3]),
            UnconditionalEdge(blocks[4], blocks[3]),
        ]
    )
    cfg.root = blocks[0]
    return cfg


def _assert_every_path_defines_returned_variable(copy_phi: bool):
    cfg = _cfg_with_equal_constants_in_phi(copy_phi)
    blocks = {node.name: node for node in cfg.nodes}

    OutOfSsaTranslation().run(decompiler_task(cfg, SSAOptions.sreedhar, [_var("p", 0), _var("q", 0)]))

    assert not any(isinstance(instruction, Phi) for instruction in cfg.instructions)
    returned = blocks[3].instructions[-1].values[0]
    for name in (1, 2, 4):
        last = blocks[name].instructions[-1]
        assert isinstance(last, Assignment) and last.destination == returned


def test_phi_with_same_constant_object_on_two_edges():
    _assert_every_path_defines_returned_variable(copy_phi=False)


def test_phi_with_equal_constants_after_phi_copy():
    _assert_every_path_defines_returned_variable(copy_phi=True)


def _cfg_with_entry_phis_in_root(origins_from_entry: dict[Variable, object]) -> tuple[ControlFlowGraph, BasicBlock]:
    """
    0 (root): v#1 = phi(<entry value> from None, v#2 from 0) for each v; v#2 = v#1 + 1; if (v#2 < n) -> 0 else 1
    1: return v#2 (first variable)
    """
    n = _var("n", 0)
    variables = list(origins_from_entry)
    block0, block1 = BasicBlock(0, []), BasicBlock(1, [])
    phis, adds = [], []
    for variable, entry_value in origins_from_entry.items():
        v1, v2 = _var(variable.name, 1), _var(variable.name, 2)
        phi = Phi(v1, [entry_value, v2])
        phi.update_phi_function({None: phi.value.operands[0], block0: v2})
        phis.append(phi)
        adds.append(Assignment(v2, BinaryOperation(OperationType.plus, [v1, Constant(1, INT)])))
    block0.instructions = phis + adds + [Branch(Condition(OperationType.less, [_var(variables[0].name, 2), n]))]
    block1.instructions = [Return([_var(variables[0].name, 2)])]
    cfg = ControlFlowGraph()
    cfg.add_nodes_from([block0, block1])
    cfg.add_edges_from([TrueCase(block0, block0), FalseCase(block0, block1)])
    cfg.root = block0
    return cfg, block0


def test_constant_phi_argument_from_function_entry():
    cfg, block0 = _cfg_with_entry_phis_in_root({_var("i", 0): Constant(0, INT)})

    OutOfSsaTranslation().run(decompiler_task(cfg, SSAOptions.sreedhar, [_var("n", 0)]))

    assert not any(isinstance(instruction, Phi) for instruction in cfg.instructions)
    assert cfg.root is not block0
    assert [edge.sink for edge in cfg.get_out_edges(cfg.root)] == [block0]
    addition = next(i for i in block0.instructions if isinstance(i, Assignment) and isinstance(i.value, BinaryOperation))
    used = addition.value.operands[0]
    assert any(isinstance(i, Assignment) and i.destination == used and i.value == Constant(0, INT) for i in cfg.root.instructions)


def test_constant_and_parameter_phi_arguments_from_function_entry():
    cfg, block0 = _cfg_with_entry_phis_in_root({_var("s", 0): Constant(0, INT), _var("j", 0): _var("a", 0)})

    OutOfSsaTranslation().run(decompiler_task(cfg, SSAOptions.sreedhar, [_var("n", 0), _var("a", 0)]))

    assert not any(isinstance(instruction, Phi) for instruction in cfg.instructions)
    assert cfg.root is not block0
    assert [edge.sink for edge in cfg.get_out_edges(cfg.root)] == [block0]
    assert any(isinstance(i, Assignment) and i.value == Constant(0, INT) for i in cfg.root.instructions)


def _task_with_unused_parameter():
    """The parameter v is unused, only its later copy v#3 is defined: v#3 = u#0 + 1; return v#3"""
    block = BasicBlock(
        0, [Assignment(_var("v", 3), BinaryOperation(OperationType.plus, [_var("u", 0), Constant(1, INT)])), Return([_var("v", 3)])]
    )
    cfg = ControlFlowGraph()
    cfg.add_node(block)
    return decompiler_task(cfg, SSAOptions.sreedhar, [_var("v", 0), _var("u", 0)]), block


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
    g1 = GlobalVariable("var_0", INT, Constant(0, INT), ssa_label=1)
    block = BasicBlock(
        0,
        [
            Assignment(_var("x", 1), BinaryOperation(OperationType.plus, [_var("a", 0), Constant(1, INT)])),
            Assignment(g1, _var("x", 1)),
            Assignment(_var("y", 2), BinaryOperation(OperationType.plus, [g1, Constant(2, INT)])),
            Return([BinaryOperation(OperationType.plus, [_var("x", 1), _var("y", 2)])]),
        ],
    )
    cfg = ControlFlowGraph()
    cfg.add_node(block)

    OutOfSsaTranslation().run(decompiler_task(cfg, SSAOptions.sreedhar, [_var("a", 0)]))

    assert [str(instruction) for instruction in block.instructions] == [
        "var_1 = a + 0x1",
        "var_0 = var_1",
        "var_2 = var_0 + 0x2",
        "return var_1 + var_2",
    ]
    assert isinstance(block.instructions[1].destination, GlobalVariable)


def test_unused_parameter_interferes_with_other_parameters():
    """The entry copy of the unused parameter v is in the interference graph and interferes with the parameter u."""
    task, _ = _task_with_unused_parameter()

    sreedhar = SreedharOutOfSSA(task)
    sreedhar._collect_parameter_entry_copies()

    assert sreedhar._interference_graph.are_interfering(_var("v", 0), _var("u", 0))
    assert not sreedhar._interference_graph.are_interfering(_var("v", 3), _var("u", 0))
    assert sreedhar._func_args == {"v": _var("v", 0), "u": _var("u", 0)}


def test_classes_of_different_types_are_not_merged():
    """A variable of the decompiled code has one type, so two classes of non-aliased variables with different types are not merged."""
    task, _ = _task_with_unused_parameter()
    sreedhar = SreedharOutOfSSA(task)
    int_class = PhiCongruenceClass([_var("x", 1)])
    other_int_class = PhiCongruenceClass([_var("y", 1)])
    char_class = PhiCongruenceClass([Variable("z", Integer.char(), ssa_label=1)])

    assert sreedhar._can_merge_classes(int_class, other_int_class)
    assert not sreedhar._can_merge_classes(int_class, char_class)


def test_renaming_keeps_global_name_and_provenance():
    """A global class keeps the global name, even if another class wants it. Every renamed variable keeps its own provenance."""
    provenance = VariableProvenance("StackVariableSourceType", -8)
    local_g = Variable("g", INT, ssa_label=1, provenance=provenance)
    g1 = GlobalVariable("g", INT, Constant(0, INT), ssa_label=1)
    congruence_map = PhiCongruenceMap(set())
    for variable in (local_g, g1):
        congruence_map.create_class(variable)

    renaming_map = congruence_map.generate_renaming_map([])

    assert renaming_map[g1].name == "g"
    assert isinstance(renaming_map[g1], GlobalVariable)
    assert renaming_map[local_g].name != "g"
    assert renaming_map[local_g].provenance is provenance


X_PROVENANCE = VariableProvenance(source_name="x", source_id=1)
Y_PROVENANCE = VariableProvenance(source_name="y", source_id=2)


def _var_from_source(name: str, label: int, provenance: VariableProvenance) -> Variable:
    return Variable(name, INT, ssa_label=label, provenance=provenance)


def _swap_loop_cfg() -> ControlFlowGraph:
    """
    0: x#0 = 1; y#0 = 2
    1: x#1 = phi(x#0 from 0, y#1 from 1); y#1 = phi(y#0 from 0, x#1 from 1); if (x#1 < 10) -> 1 else 2
    2: return x#1 - y#1
    The variables x#i and y#i come from the source variables x and y.
    """
    x0, x1 = (_var_from_source("x", label, X_PROVENANCE) for label in (0, 1))
    y0, y1 = (_var_from_source("y", label, Y_PROVENANCE) for label in (0, 1))
    block0, block1, block2 = BasicBlock(0, []), BasicBlock(1, []), BasicBlock(2, [])
    block0.instructions = [Assignment(x0, Constant(1, INT)), Assignment(y0, Constant(2, INT))]
    block1.instructions = [
        _phi(x1, [(block0, x0), (block1, y1)]),
        _phi(y1, [(block0, y0), (block1, x1)]),
        Branch(Condition(OperationType.less, [x1, Constant(10, INT)])),
    ]
    block2.instructions = [Return([BinaryOperation(OperationType.minus, [x1, y1])])]
    cfg = ControlFlowGraph()
    cfg.add_nodes_from([block0, block1, block2])
    cfg.add_edges_from([UnconditionalEdge(block0, block1), TrueCase(block1, block1), FalseCase(block1, block2)])
    cfg.root = block0
    return cfg


def test_lifted_constant_keeps_provenance_of_phi_destination():
    """The variable a constant Phi argument is lifted into only feeds the Phi, so it denotes the value of the Phi destination."""
    cfg, block0 = _cfg_with_entry_phis_in_root({_var("i", 0): Constant(0, INT)})
    phi = block0.instructions[0]
    phi.rename_destination(phi.destination, _var_from_source("i", 1, X_PROVENANCE))

    ConstantLifter(decompiler_task(cfg, SSAOptions.sreedhar, [_var("n", 0)])).perform()

    lifted = [i.destination for i in cfg.instructions if isinstance(i, Assignment) and i.value == Constant(0, INT)]
    assert len(lifted) == 1 and lifted[0].name == "v_const"
    assert lifted[0] in phi.requirements
    assert lifted[0].provenance is X_PROVENANCE


def test_copy_of_phi_resource_keeps_its_provenance():
    """The resources of the swapping Phis interfere, so copies are inserted. A copy holds the value of the copied variable."""
    sreedhar = SreedharOutOfSSA(decompiler_task(_swap_loop_cfg(), SSAOptions.sreedhar, []))
    sreedhar._initialize_congruence_classes()
    sreedhar._collect_phi_origins()
    sreedhar._collect_parameter_entry_copies()
    sreedhar._compute_liveness()

    sreedhar._eliminate_phi_resource_interference()

    copies = [
        assignment
        for helper in sreedhar._assignment_helpers.values()
        for assignment in helper.get_all_assigns()
        if SreedharOutOfSSA._PHI_COPY_NAME in (assignment.destination.name, assignment.value.name)
    ]
    assert copies
    for copy in copies:
        assert copy.destination.provenance is copy.value.provenance
        assert copy.destination.provenance in (X_PROVENANCE, Y_PROVENANCE)


def test_temporary_of_copy_cycle_keeps_provenance():
    """The swap x, y = y, x needs a temporary, which saves the value of x and so denotes the source variable x."""
    x, y = Variable("x", INT, provenance=X_PROVENANCE), Variable("y", INT, provenance=Y_PROVENANCE)
    sreedhar = SreedharOutOfSSA(decompiler_task(_swap_loop_cfg(), SSAOptions.sreedhar, []))

    sequence = list(sreedhar._sequentialize_parallel_copies([Assignment(x, y), Assignment(y, x)]))

    temporary = sequence[0].destination
    assert temporary.name.startswith(SreedharOutOfSSA._TMP_COPY_NAME)
    assert sequence[0].value == x
    assert temporary.provenance is X_PROVENANCE

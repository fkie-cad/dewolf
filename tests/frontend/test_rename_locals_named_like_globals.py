"""A local variable with the name of a global variable of the function is renamed, because the pipeline identifies variables by name."""

from decompiler.frontend.binaryninja.frontend import BinaryninjaFrontend
from decompiler.structures.graphs.cfg import BasicBlock, ControlFlowGraph
from decompiler.structures.pseudo import (
    Assignment,
    BinaryOperation,
    Call,
    Constant,
    GlobalVariable,
    ImportedFunctionSymbol,
    Integer,
    ListOperation,
    OperationType,
    Phi,
    UnaryOperation,
    Variable,
)
from decompiler.task import DecompilerTask


def test_local_variable_named_like_global_variable_is_renamed():
    """
    gid#1 = getegid()          ->  gid_local#1 = getegid()
    setegid(gid#1)             ->  setegid(gid_local#1)
    gid#2 = 0x1                ->  gid#2 = 0x1  (global variable, unchanged)
    """
    local_gid = Variable("gid", Integer.int32_t(), ssa_label=1)
    global_gid = GlobalVariable("gid", Integer.int32_t(), ssa_label=2, initial_value=Constant(0, Integer.int32_t()))
    parameter = Variable("gid", Integer.int32_t())
    cfg = ControlFlowGraph()
    cfg.add_node(
        BasicBlock(
            0,
            [
                Assignment(ListOperation([local_gid]), Call(ImportedFunctionSymbol("getegid", 0x10), [])),
                Assignment(ListOperation([]), Call(ImportedFunctionSymbol("setegid", 0x20), [local_gid.copy()])),
                Assignment(global_gid, Constant(1, Integer.int32_t())),
            ],
        )
    )
    task = DecompilerTask(name="test", function_identifier="", cfg=cfg, function_parameters=[parameter])
    task.source_names.aliased_versions = {("gid", 1): None, ("x", 1): None}

    BinaryninjaFrontend.rename_locals_named_like_globals(task)

    instructions = cfg.nodes[0].instructions
    assert instructions[0].destination == ListOperation([Variable("gid_local", Integer.int32_t(), ssa_label=1)])
    assert instructions[1].value.parameters == [Variable("gid_local", Integer.int32_t(), ssa_label=1)]
    assert instructions[2].destination.name == "gid" and isinstance(instructions[2].destination, GlobalVariable)
    assert task.function_parameters == [Variable("gid_local", Integer.int32_t())]
    assert set(task.source_names.aliased_versions) == {("gid_local", 1), ("x", 1)}


def test_local_variable_without_global_of_same_name_is_not_renamed():
    local_gid = Variable("gid", Integer.int32_t(), ssa_label=1)
    cfg = ControlFlowGraph()
    cfg.add_node(BasicBlock(0, [Assignment(local_gid, Constant(1, Integer.int32_t()))]))
    task = DecompilerTask(name="test", function_identifier="", cfg=cfg)

    BinaryninjaFrontend.rename_locals_named_like_globals(task)

    assert cfg.nodes[0].instructions[0].destination.name == "gid"


def test_local_variable_in_phi_and_nested_expression_is_renamed():
    """
    BB0: gid#1 = 0x1                 BB1: gid#2 = gid#1 + 0x2
    BB2: gid#3 = ϕ(gid#1, gid#2)     x#1 = *(&(gid#4)) where gid#4 is the global variable
    """
    local = Variable("gid", Integer.int32_t(), ssa_label=1)
    global_gid = GlobalVariable("gid", Integer.int32_t(), ssa_label=4, initial_value=Constant(0, Integer.int32_t()))
    cfg = ControlFlowGraph()
    block_0 = BasicBlock(0, [Assignment(local.copy(), Constant(1, Integer.int32_t()))])
    block_1 = BasicBlock(
        1, [Assignment(local.copy(ssa_label=2), BinaryOperation(OperationType.plus, [local.copy(), Constant(2, Integer.int32_t())]))]
    )
    phi = Phi(local.copy(ssa_label=3), [local.copy(), local.copy(ssa_label=2)], {block_0: local.copy(), block_1: local.copy(ssa_label=2)})
    block_2 = BasicBlock(
        2,
        [
            phi,
            Assignment(
                Variable("x", Integer.int32_t(), ssa_label=1),
                UnaryOperation(OperationType.dereference, [UnaryOperation(OperationType.address, [global_gid])]),
            ),
        ],
    )
    cfg.add_nodes_from([block_0, block_1, block_2])
    task = DecompilerTask(name="test", function_identifier="", cfg=cfg)

    BinaryninjaFrontend.rename_locals_named_like_globals(task)

    renamed = Variable("gid_local", Integer.int32_t(), ssa_label=1)
    assert block_0.instructions[0].destination == renamed
    assert block_1.instructions[0].destination == renamed.copy(ssa_label=2)
    assert block_1.instructions[0].value.operands[0] == renamed
    assert phi.destination == renamed.copy(ssa_label=3)
    assert phi.value.operands == [renamed, renamed.copy(ssa_label=2)]
    assert phi.origin_block == {block_0: renamed, block_1: renamed.copy(ssa_label=2)}
    assert block_2.instructions[1].value.operand.operand == global_gid

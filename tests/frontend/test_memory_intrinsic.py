"""Intrinsics that write memory (MLIL_MEMORY_INTRINSIC_SSA), e.g. GCC -O2 zero-fills a local with x86 rep stos:

BN: rdi#28, rcx#2 = __memfill_u32(&var_168, rax#33, 0x24) @ mem#0 -> mem#39

They used to be dropped by the lifter (unknown expression), so the memory version and the register outputs had no definition
and insert-missing-definitions failed with "Memory version N does not exist" or "... has no definition".
"""

from unittest.mock import MagicMock

from binaryninja import mediumlevelil
from decompiler.frontend.binaryninja.handlers.calls import CallHandler
from decompiler.pipeline.dataflowanalysis import DeadCodeElimination
from decompiler.pipeline.preprocessing import InsertMissingDefinitions
from decompiler.structures.graphs.cfg import BasicBlock, ControlFlowGraph
from decompiler.structures.pseudo import (
    Assignment,
    Call,
    Constant,
    Integer,
    IntrinsicSymbol,
    ListOperation,
    Return,
    UnaryOperation,
    Variable,
)
from decompiler.structures.pseudo.instructions import Relation
from decompiler.structures.pseudo.operations import OperationType
from decompiler.task import DecompilerTask
from decompiler.util.options import Options


def _memfill(buf: Variable, rdi: Variable, rcx: Variable, writes_memory: int) -> Assignment:
    address = UnaryOperation(OperationType.address, [buf])
    return Assignment(
        ListOperation([rdi, rcx]),
        Call(
            IntrinsicSymbol("__memfill_u32"), [address, Variable("rax", Integer.int64_t(), 0), Constant(0x24)], writes_memory=writes_memory
        ),
    )


def test_memory_intrinsic_is_lifted_like_a_call_writing_memory():
    rdi, rcx = Variable("rdi", Integer.int64_t(), 28), Variable("rcx", Integer.int64_t(), 2)
    address, value, count = Variable("p"), Variable("rax", Integer.int64_t(), 33), Constant(0x24)
    instruction = MagicMock(dest_memory=39, src_memory=0, output=[MagicMock(), MagicMock()], params=[MagicMock(), MagicMock(), MagicMock()])
    instruction.intrinsic.__str__.return_value = "__memfill_u32"
    lifted = dict(zip(map(id, instruction.output + instruction.params), [rdi, rcx, address, value, count]))
    handler = MagicMock()
    handler._lifter.lift.side_effect = lambda obj, **kwargs: lifted[id(obj)]

    assignment = CallHandler.lift_memory_intrinsic(handler, instruction)

    assert assignment.destination == ListOperation([rdi, rcx])
    assert assignment.value == Call(IntrinsicSymbol("__memfill_u32"), [address, value, count])
    assert assignment.writes_memory == 39
    assert assignment.definitions == [rdi, rcx]


def test_memory_intrinsic_handler_is_registered():
    lifter = MagicMock(HANDLERS={})
    CallHandler(lifter).register()
    assert lifter.HANDLERS[mediumlevelil.MediumLevelILMemoryIntrinsicSsa].__name__ == "lift_memory_intrinsic"


def _task(instructions) -> DecompilerTask:
    cfg = ControlFlowGraph()
    cfg.add_node(BasicBlock(0, instructions=instructions))
    return DecompilerTask(name="test", function_identifier="", cfg=cfg, options=Options.load_default_options())


def test_memory_version_of_the_intrinsic_defines_the_aliased_variable_and_dead_outputs_are_removed():
    """
    rdi#1, rcx#1 = __memfill_u32(&buf#0, rax#0, 0x24)   (writes mem#1)
    return buf#1
    insert-missing-definitions relates buf#1 to buf#0 (the fill may change buf); dead-code elimination then drops the unused
    register outputs but keeps the call, which writes buf.
    """
    buf0, buf1 = Variable("buf", Integer.int32_t(), 0, is_aliased=True), Variable("buf", Integer.int32_t(), 1, is_aliased=True)
    rdi, rcx = Variable("rdi", Integer.int64_t(), 1), Variable("rcx", Integer.int64_t(), 1)
    memfill = _memfill(buf0, rdi, rcx, writes_memory=1)
    task = _task([memfill, Return([buf1])])

    InsertMissingDefinitions().run(task)
    [node] = task.graph.nodes
    assert node.instructions == [memfill, Relation(buf1, buf0), Return([buf1])]

    DeadCodeElimination().run(task)
    [call, relation, ret] = node.instructions
    assert call.destination == ListOperation([])
    assert call.value == memfill.value and call.writes_memory == 1
    assert (relation, ret) == (Relation(buf1, buf0), Return([buf1]))


def test_used_output_of_the_intrinsic_is_kept():
    buf0 = Variable("buf", Integer.int32_t(), 0, is_aliased=True)
    rdi, rcx = Variable("rdi", Integer.int64_t(), 1), Variable("rcx", Integer.int64_t(), 1)
    memfill = _memfill(buf0, rdi, rcx, writes_memory=1)
    task = _task([memfill, Return([rdi])])

    InsertMissingDefinitions().run(task)
    DeadCodeElimination().run(task)

    [node] = task.graph.nodes
    assert node.instructions[0].destination == ListOperation([rdi, rcx])

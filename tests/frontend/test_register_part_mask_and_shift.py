"""
Writes into and reads from a part of a register at an offset (MLIL_SET_VAR_FIELD / MLIL_VAR_FIELD), e.g. eax.ah or rax:4.d.

Binary Ninja gives the offset of the part in bytes. The lifted mask keeps all bits except the written part, and the shifts are in bits.
"""

from unittest.mock import MagicMock

import pytest
from decompiler.frontend.binaryninja.handlers.assignments import AssignmentHandler
from decompiler.structures.pseudo import BinaryOperation, Constant, Integer, OperationType, UnaryOperation, Variable


def _lift_masked_write(width: int, offset: int, size: int):
    """Lift `reg#2.part = x#1 @ reg#1` for a register of the given width and a part of the given size at the given offset (bytes)."""
    reg_type, part_type = Integer(width * 8), Integer(size * 8)
    reg_1, reg_2, x = Variable("reg", reg_type, ssa_label=1), Variable("reg", reg_type, ssa_label=2), Variable("x", part_type, ssa_label=1)
    instruction = MagicMock(offset=offset, size=size)
    instruction.dest.var.type.width = width
    lifted = {
        id(instruction.dest.type): reg_type,
        id(instruction.dest): reg_2,
        id(instruction.prev): reg_1,
        id(instruction.src): x,
        id(instruction.src.expr_type): part_type,
        id(instruction.expr_type): reg_type,
    }
    handler = MagicMock(BYTE_SIZE=8)
    handler._lifter.is_omitting_masks = True
    handler._lifter.lift.side_effect = lambda obj, **kwargs: lifted[id(obj)]
    for helper in ("_lift_masked_operand", "_get_all_ones_mask_for_type"):
        getattr(handler, helper).side_effect = getattr(AssignmentHandler, helper).__get__(handler)
    assignment = AssignmentHandler.lift_set_field(handler, instruction)
    assert assignment.destination == reg_2
    assert assignment.value.operation == OperationType.bitwise_or
    kept, written = assignment.value.operands
    assert kept.operation == OperationType.bitwise_and and kept.operands[0] == reg_1
    assert written.operation == OperationType.left_shift and written.operands[0] == x
    return kept.operands[1].value, written.operands[1].value


@pytest.mark.parametrize(
    "width, offset, size, mask, shift",
    [
        (4, 1, 1, 0xFFFF00FF, 8),  # eax.ah = x
        (8, 4, 4, 0x00000000FFFFFFFF, 32),  # rax:4.d = x, e.g. the second member of a struct of two ints in a register
        (8, 2, 2, 0xFFFFFFFF0000FFFF, 16),
        (8, 1, 1, 0xFFFFFFFFFFFF00FF, 8),
    ],
)
def test_write_into_register_part_keeps_the_other_bits(width, offset, size, mask, shift):
    assert _lift_masked_write(width, offset, size) == (mask, shift)


@pytest.mark.parametrize("offset, size, shift", [(1, 1, 8), (4, 4, 32), (2, 2, 16)])
def test_read_of_register_part_shifts_by_bits(offset, size, shift):
    """`x = reg:offset.part` is lifted as (part type)(reg >> 8 * offset)."""
    reg = Variable("reg", Integer.int64_t(), ssa_label=1)
    instruction = MagicMock(offset=offset, size=size)
    handler = MagicMock(BYTE_SIZE=8)
    handler._lifter.lift.side_effect = lambda obj, **kwargs: reg

    lifted = AssignmentHandler.lift_get_field(handler, instruction)

    assert lifted == UnaryOperation(
        OperationType.cast,
        [BinaryOperation(OperationType.right_shift_us, [reg, Constant(shift, Integer.int32_t())])],
        Integer.int64_t().resize(size * 8),
    )

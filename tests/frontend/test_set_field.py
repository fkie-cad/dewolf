"""A field write into an aliased struct must modify the struct version before the write (BN: `prev`), not the one after it.

BN: a.filled @ mem#33 -> mem#34 = a.filled @ mem#33 + 1
If the struct operand were a#34 (dest), a#34 would be used before insert-missing-definitions adds `a#34 -> a#33`
after the write. a#34 is then live from the function entry, interferes with a#0 and out-of-SSA fails
(coreutils users add_utmp, df canonicalize_filename_mode).
"""

from unittest.mock import MagicMock

import binaryninja
from decompiler.frontend.binaryninja.handlers.assignments import AssignmentHandler
from decompiler.structures.pseudo import ArrayType, BinaryOperation, Constant, Integer, OperationType, Pointer, UnaryOperation, Variable
from decompiler.structures.pseudo.complextypes import ComplexTypeMember, Struct
from decompiler.structures.pseudo.operations import MemberAccess


def test_struct_field_write_modifies_the_previous_version():
    struct_type = Struct(16, "utmp_alloc", {8: ComplexTypeMember(64, "filled", 8, Integer.int64_t())})
    a33 = Variable("a", struct_type, ssa_label=33, is_aliased=True)
    a34 = Variable("a", struct_type, ssa_label=34, is_aliased=True)
    one = Constant(1, Integer.int64_t())

    instruction = MagicMock(offset=8)
    instruction.dest.type = MagicMock(spec=binaryninja.NamedTypeReferenceType)
    instruction.dest.version = 34
    lifted = {id(instruction.dest.type): struct_type, id(instruction.prev): a33, id(instruction.dest): a34, id(instruction.src): one}
    handler = MagicMock()
    handler._lifter.lift.side_effect = lambda obj, **kwargs: lifted[id(obj)]

    assignment = AssignmentHandler.lift_set_field(handler, instruction, is_aliased=True)

    assert isinstance(assignment.destination, MemberAccess)
    assert assignment.destination.struct_variable == a33
    assert assignment.destination.writes_memory == 34
    assert assignment.requirements == [a33]
    assert assignment.definitions == []


def _lift_array_element_write(offset: int):
    """Lift BN `out[offset / 4] @ mem#1 -> mem#2 = 0x25` into the aliased local array `int out[16]`."""
    array_type = ArrayType(Integer.int32_t(), 16)
    out1 = Variable("out", array_type, ssa_label=1, is_aliased=True)
    out2 = Variable("out", array_type, ssa_label=2, is_aliased=True)
    value = Constant(0x25, Integer.int32_t())

    instruction = MagicMock(offset=offset)
    instruction.dest.version = 2
    instruction.function.view.address_size = 8
    lifted = {
        id(instruction.dest.type): array_type,
        id(instruction.prev): out1,
        id(instruction.dest): out2,
        id(instruction.src): value,
        id(instruction.src.expr_type): Integer.int32_t(),
    }
    handler = MagicMock(BYTE_SIZE=8)
    handler._lift_array_element_destination.side_effect = lambda assignment: AssignmentHandler._lift_array_element_destination(
        handler, assignment
    )
    handler._lifter.lift.side_effect = lambda obj, **kwargs: lifted[id(obj)]
    return AssignmentHandler.lift_set_field(handler, instruction, is_aliased=True), out1, value


def test_array_element_write_is_lifted_as_store_at_offset():
    assignment, out1, value = _lift_array_element_write(offset=4)

    address = UnaryOperation(OperationType.address, [out1], vartype=Pointer(Integer.int32_t(), 64))
    expected = UnaryOperation(
        OperationType.dereference,
        [BinaryOperation(OperationType.plus, [address, Constant(4, Integer.int64_t())], vartype=address.type)],
        vartype=Integer.int32_t(),
        writes_memory=2,
    )
    assert assignment.destination == expected
    assert assignment.destination.writes_memory == 2
    assert assignment.value == value
    assert assignment.requirements == [out1]
    assert assignment.definitions == []


def test_array_element_write_at_offset_zero_is_lifted_as_store():
    assignment, out1, value = _lift_array_element_write(offset=0)

    address = UnaryOperation(OperationType.address, [out1], vartype=Pointer(Integer.int32_t(), 64))
    assert assignment.destination == UnaryOperation(OperationType.dereference, [address], vartype=Integer.int32_t(), writes_memory=2)
    assert assignment.value == value


def test_non_aliased_array_element_write_keeps_bit_masking():
    """
    A non-aliased SSA field write `out#2.d = 0x25 @ out#1` must define the new version out#2. A store into memory does not
    define any variable, so this write is still lifted as `out#2 = (out#1 & mask) | (0x25 << 32)`.
    """
    array_type = ArrayType(Integer.int32_t(), 16)
    out2 = Variable("out", array_type, ssa_label=2)
    instruction = MagicMock(offset=4)
    handler = MagicMock(BYTE_SIZE=8)
    handler._lifter.lift.side_effect = lambda obj, **kwargs: array_type if obj is instruction.dest.type else out2

    assignment = AssignmentHandler.lift_set_field(handler, instruction, is_aliased=False)

    assert assignment.destination == out2
    assert assignment.value == handler._lift_masked_operand.return_value
    handler._lift_array_element_destination.assert_not_called()

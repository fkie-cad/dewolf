"""Field writes whose struct operand is not a struct in memory must not crash with "... has no attribute 'get_member_name_by_offset'".

1. MLIL_SET_VAR_SSA_FIELD into a struct held in a register (bash printf_builtin mbstate_t in rax, iproute2 dpll div_t in r12):
     rax_59#231 = zx.d([s_1#86].b @ mem#229)
     rax_99#238.__count = ps.__count @ mem#229 @ rax_99#231
     rax_99#239.__value = ps.__value @ mem#229 @ rax_99#238
   The write defines the new register version rax_99#238, which a member access (a memory write) does not. Like a write into a
   register part, it is lifted as a contraction (int) rax_99#238 = ps.__count at offset 0 and by bit masking otherwise.
   Lifted as a member access, its struct operand rax_99#231, which has no definition, was resolved by lift_variable_ssa to
   rax_59#231 (uint32_t) of the same storage, and the member name lookup crashed.
2. MLIL_STORE_STRUCT_SSA through a pointer to a union or a non-struct type (gnulib parse_datetime_body, rsyslog pthread_mutex_t):
     [rdx_32#5 - 1 - -1 + -1].b = rcx_10#2 @ mem#7 -> mem#8   (rdx_32 is a void*)
   is lifted like the corresponding read MLIL_LOAD_STRUCT: a member access with the name field_<offset>.
"""

from unittest.mock import MagicMock

import binaryninja
import pytest
from decompiler.frontend.binaryninja.handlers.assignments import AssignmentHandler
from decompiler.structures.pseudo import BinaryOperation, CustomType, Integer, OperationType, Pointer, UnaryOperation, Variable
from decompiler.structures.pseudo.complextypes import ComplexTypeMember, Struct, Union
from decompiler.structures.pseudo.operations import MemberAccess

MBSTATE = Struct(
    64,
    "__mbstate_t",
    {0: ComplexTypeMember(32, "__count", 0, Integer.int32_t()), 4: ComplexTypeMember(32, "__value", 4, Integer.int32_t())},
)


def _lift_register_struct_field_write(offset: int):
    """
    Lift BN `rax_99#239.<member at offset> = ps.<member> @ mem#229 @ rax_99#238`, a non-aliased SSA field write into mbstate_t in rax.
    The previous version is lifted as the variable defining it, of another name and type (see lift_variable_ssa).
    """
    rax_99_239 = Variable("rax_99", MBSTATE, ssa_label=239)
    rax_59_238 = Variable("rax_59", Integer.uint32_t(), ssa_label=238)
    member = MemberAccess(offset, MBSTATE.get_member_name_by_offset(offset), [Variable("ps", MBSTATE, ssa_label=229, is_aliased=True)])

    instruction = MagicMock(offset=offset, size=4)
    instruction.dest.type = MagicMock(spec=binaryninja.NamedTypeReferenceType)
    instruction.dest.var.type.width = 8
    lifted = {
        id(instruction.dest.type): MBSTATE,
        id(instruction.dest): rax_99_239,
        id(instruction.prev): rax_59_238,
        id(instruction.src): member,
        id(instruction.src.expr_type): Integer.int32_t(),
        id(instruction.expr_type): MBSTATE,
    }
    handler = MagicMock(BYTE_SIZE=8)
    handler._lifter.is_omitting_masks = True
    handler._lifter.lift.side_effect = lambda obj, **kwargs: lifted[id(obj)]
    for helper in ("_lift_contraction", "_lift_masked_operand", "_get_all_ones_mask_for_type"):
        getattr(handler, helper).side_effect = getattr(AssignmentHandler, helper).__get__(handler)
    handler._contraction_type.side_effect = AssignmentHandler._contraction_type
    return AssignmentHandler.lift_set_field(handler, instruction), rax_99_239, rax_59_238, member


def test_register_struct_field_write_at_offset_zero_defines_the_new_version_by_contraction():
    assignment, rax_99_239, _, member = _lift_register_struct_field_write(offset=0)

    assert assignment.destination == UnaryOperation(OperationType.cast, [rax_99_239], vartype=Integer.int32_t(), contraction=True)
    assert assignment.definitions == [rax_99_239]
    assert assignment.writes_memory is None
    assert assignment.value == member


def test_register_struct_field_write_at_offset_four_defines_the_new_version_by_masking():
    assignment, rax_99_239, rax_59_238, member = _lift_register_struct_field_write(offset=4)

    assert assignment.destination == rax_99_239
    assert assignment.definitions == [rax_99_239]
    assert assignment.writes_memory is None
    assert isinstance(assignment.value, BinaryOperation) and assignment.value.operation == OperationType.bitwise_or
    kept, written = assignment.value.operands
    assert kept.operation == OperationType.bitwise_and and kept.operands[0] == rax_59_238
    assert written.operation == OperationType.left_shift and written.operands[0] == member and written.operands[1].value == 32


def _lift_store_struct(pointer_type, offset: int) -> MemberAccess:
    """Lift BN `[ptr#5 + offset].b = value#2 @ mem#7 -> mem#8` for a pointer ptr of the given type."""
    ptr = Variable("ptr", pointer_type, ssa_label=5)
    value = Variable("value", Integer.char(), ssa_label=2)
    instruction = MagicMock(offset=offset, dest_memory=8)
    lifted = {id(instruction.dest.expr_type): pointer_type, id(instruction.dest): ptr, id(instruction.src): value}
    handler = MagicMock()
    handler._lifter.lift.side_effect = lambda obj, **kwargs: lifted[id(obj)]

    assignment = AssignmentHandler.lift_store_struct(handler, instruction)

    assert isinstance(assignment.destination, MemberAccess)
    assert assignment.destination.struct_variable == ptr
    assert assignment.destination.member_offset == offset
    assert assignment.destination.writes_memory == 8
    assert assignment.value == value
    return assignment.destination


@pytest.mark.parametrize(
    "pointee",
    [
        CustomType.void(),
        Union(
            320,
            "pthread_mutex_t",
            [ComplexTypeMember(320, "__size", 0, Integer.char()), ComplexTypeMember(64, "__align", 0, Integer.int64_t())],
        ),
        Integer.int32_t(),
        Pointer(Integer.char()),
    ],
)
def test_store_struct_through_pointer_to_non_struct_uses_field_name(pointee):
    assert _lift_store_struct(Pointer(pointee), offset=0x10).member_name == "field_0x10"
    assert _lift_store_struct(Pointer(pointee), offset=-1).member_name == "field_minus_0x1"


def test_store_struct_through_pointer_to_struct_uses_member_name():
    assert _lift_store_struct(Pointer(MBSTATE), offset=4).member_name == "__value"


@pytest.mark.parametrize(
    "destination_type, size, expected",
    [
        (MBSTATE, 32, Integer.int32_t()),  # the member at offset 0
        (MBSTATE, 16, Integer(16)),  # no member of that size
        (Union(64, "u", [ComplexTypeMember(64, "l", 0, Integer.int64_t())]), 32, Integer(32)),
        (Integer.int64_t(), 32, Integer.int32_t()),  # a register part, as before
    ],
)
def test_contraction_type_of_a_struct_is_no_resized_struct(destination_type, size, expected):
    assert AssignmentHandler._contraction_type(destination_type, size) == expected

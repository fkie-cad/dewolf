"""Module implementing the AssignmentHandler for binaryninja."""

import logging
from functools import partial

import binaryninja
from binaryninja import mediumlevelil
from decompiler.frontend.lifter import Handler
from decompiler.structures.pseudo import (
    ArrayType,
    Assignment,
    BinaryOperation,
    Constant,
    Expression,
    GlobalVariable,
    Integer,
    Operation,
    OperationType,
    Pointer,
    RegisterPair,
    Type,
    UnaryOperation,
)
from decompiler.structures.pseudo.complextypes import Class, ComplexType, Struct, Union
from decompiler.structures.pseudo.operations import MemberAccess


class AssignmentHandler(Handler):
    """Handler for assignments, split assignments as well as field accesses."""

    def register(self):
        """Register the handler with the parent ObserverLifter."""
        self._lifter.HANDLERS.update(
            {
                mediumlevelil.MediumLevelILSetVar: self.lift_assignment,
                mediumlevelil.MediumLevelILSetVarSsa: self.lift_assignment,
                mediumlevelil.MediumLevelILSetVarField: self.lift_set_field,
                mediumlevelil.MediumLevelILSetVarSsaField: self.lift_set_field,
                mediumlevelil.MediumLevelILSetVarSplit: self.lift_split_assignment,
                mediumlevelil.MediumLevelILSetVarSplitSsa: self.lift_split_assignment,
                mediumlevelil.MediumLevelILSetVarAliased: partial(self.lift_assignment, is_aliased=True),
                mediumlevelil.MediumLevelILSetVarAliasedField: partial(self.lift_set_field, is_aliased=True),
                mediumlevelil.MediumLevelILVarField: self.lift_get_field,
                mediumlevelil.MediumLevelILVarSsaField: self.lift_get_field,
                mediumlevelil.MediumLevelILVarAliasedField: partial(self.lift_get_field, is_aliased=True),
                mediumlevelil.MediumLevelILStore: self.lift_store,
                mediumlevelil.MediumLevelILStoreSsa: self.lift_store,
                mediumlevelil.MediumLevelILStoreStruct: self.lift_store_struct,
                mediumlevelil.MediumLevelILStoreStructSsa: self.lift_store_struct,
                mediumlevelil.MediumLevelILLowPart: self._lift_mask_high,
            }
        )

    def lift_assignment(self, assignment: mediumlevelil.MediumLevelILSetVar, is_aliased=False, **kwargs) -> Assignment:
        """Lift assignment operations (e.g. eax = ebx)."""
        return Assignment(
            self._lifter.lift(assignment.dest, is_aliased=is_aliased, parent=assignment),
            self._lifter.lift(assignment.src, parent=assignment),
        )

    def lift_set_field(self, assignment: mediumlevelil.MediumLevelILSetVarField, is_aliased=False, **kwargs) -> Assignment:
        """
        Lift an instruction writing to a subset of the given value.
        case 1: writing into a member of a struct in memory (aliased): book.title = value
                lift as struct_member(book, title, writes_memory) = value
        case 2: writing into lower register part (offset 0): eax.al = value
                lift as contraction (char) eax = value
        case 3: writing into higher register part: eax.ah = value
                lift using bit masking eax = (eax & 0xffff00ff) | (value << 8)
        case 4: writing into an element of an array in memory (aliased): arr[1] = value (int arr[16])
                lift as store *(&arr + 4) = value
        A non-aliased SSA field write, e.g. into a struct held in a register (div_t in r12: r12#2.quot = x @ r12#1), defines the new
        version r12#2, which a member access or store does not, so it is lifted as case 2 or 3 like a register part.
        """
        # case 1 (struct in memory), avoid set field of named integers:
        dest_type = self._lifter.lift(assignment.dest.type)
        if (
            is_aliased
            and isinstance(assignment.dest.type, binaryninja.NamedTypeReferenceType)
            and (isinstance(dest_type, Struct) or isinstance(dest_type, Class))
        ):  # otherwise get_member_by_offset not available
            # the field write modifies the struct version before the write (prev); its new version is defined afterwards
            struct_variable = self._lifter.lift(assignment.prev, is_aliased=True, parent=assignment)
            destination = MemberAccess(
                offset=assignment.offset,
                member_name=struct_variable.type.get_member_name_by_offset(assignment.offset),
                operands=[struct_variable],
                writes_memory=assignment.dest.version,
            )
            value = self._lifter.lift(assignment.src)
        # case 4 (array element), checked before the contraction so arr[0] is not lifted as a cast of the array:
        elif is_aliased and isinstance(dest_type, ArrayType):
            destination = self._lift_array_element_destination(assignment)
            value = self._lifter.lift(assignment.src)
        # case 2 (contraction):
        elif assignment.offset == 0 and self._lifter.is_omitting_masks:
            destination = self._lift_contraction(assignment, is_aliased=is_aliased, parent=assignment)
            value = self._lifter.lift(assignment.src)
        # case 3 (bit masking):
        else:
            destination = self._lifter.lift(assignment.dest, is_aliased=is_aliased, parent=assignment)
            value = self._lift_masked_operand(assignment)
        return Assignment(destination, value)

    def _lift_array_element_destination(self, assignment: mediumlevelil.MediumLevelILSetVarField) -> UnaryOperation:
        """
        Lift the destination of a write into an array element as dereference of the array address plus the byte offset,
        in the same way array element reads (e.g. [&arr + 4].d) are lifted.
        The write modifies the array version before the write (prev); its new version is defined afterwards.
        """
        array_variable = self._lifter.lift(assignment.prev, is_aliased=True, parent=assignment)
        address = UnaryOperation(
            OperationType.address,
            [array_variable],
            vartype=Pointer(array_variable.type.type, assignment.function.view.address_size * self.BYTE_SIZE),
        )
        if assignment.offset:
            address = BinaryOperation(
                OperationType.plus, [address, Constant(assignment.offset, Integer(address.type.size, signed=True))], vartype=address.type
            )
        return UnaryOperation(
            OperationType.dereference,
            [address],
            vartype=self._lifter.lift(assignment.src.expr_type, parent=assignment),
            writes_memory=assignment.dest.version,
        )

    def lift_get_field(self, instruction: mediumlevelil.MediumLevelILVarField, is_aliased=False, **kwargs) -> Operation:
        """
        Lift an instruction accessing a field from the outside.

        case 1: struct member read access e.g. (x = )book.title
                lift as (x = ) struct_member(book, title)
        case 2: accessing register portion e.g. (x = )eax.ah
                lift as (x = ) (uint8_t)(eax >> 8); the offset of the field is in bytes, the shift in bits
        (x = ) <- for the sake of example, only rhs expression is lifted here.
        """
        source = self._lifter.lift(instruction.src, is_aliased=is_aliased, parent=instruction)
        if isinstance(source.type, Struct) or isinstance(source.type, Class) or isinstance(source.type, Union):
            return self._get_field_as_member_access(instruction, source, **kwargs)
        cast_type = source.type.resize(instruction.size * self.BYTE_SIZE)
        if instruction.offset:
            return UnaryOperation(
                OperationType.cast,
                [BinaryOperation(OperationType.right_shift_us, [source, Constant(instruction.offset * self.BYTE_SIZE, Integer.int32_t())])],
                cast_type,
            )
        return UnaryOperation(OperationType.cast, [source], vartype=cast_type, contraction=True)

    def _get_field_as_member_access(self, instruction: mediumlevelil.MediumLevelILVarField, source: Expression, **kwargs) -> MemberAccess:
        """Lift MLIL var_field as struct or union member read access."""
        if isinstance(source.type, Struct) or isinstance(source.type, Class):
            member_name = source.type.get_member_name_by_offset(instruction.offset)
        elif parent := kwargs.get("parent", None):
            parent_type = self._lifter.lift(parent.dest.type)
            member_name = source.type.get_member_name_by_type(parent_type)
        else:
            logging.warning(f"Cannot get member name for instruction {instruction}")
            member_name = f"field_{hex(instruction.offset)}"
        return MemberAccess(
            offset=instruction.offset,
            member_name=member_name,
            operands=[source],
        )

    def lift_store(self, assignment: mediumlevelil.MediumLevelILStoreSsa, **kwargs) -> Assignment:
        """Lift a store operation to pseudo (e.g. [ebp+4] = eax, or [global_var_label] = 25)."""
        return Assignment(
            self._lift_store_destination(assignment),
            self._lifter.lift(assignment.src),
        )

    def _lift_store_destination(self, store_assignment: mediumlevelil.MediumLevelILStoreSsa) -> UnaryOperation | GlobalVariable:
        """
        Lift destination operand of store operation which is used for modelling both assignments of dereferences and global variables.
        """
        memory_version = store_assignment.dest_memory
        store_destination = self._lifter.lift(store_assignment.dest, parent=store_assignment)
        if isinstance(store_destination, GlobalVariable):
            store_destination.ssa_label = memory_version
            return store_destination
        return UnaryOperation(OperationType.dereference, [store_destination], vartype=store_destination.type, writes_memory=memory_version)

    def _lift_contraction(self, assignment: mediumlevelil.MediumLevelILSetVarField, is_aliased=False, **kwargs) -> UnaryOperation:
        """
        Lift assignment to lower register part (offset 0 from register start) as contraction (cast)

        e.g.:
        eax.al = 10;
        becomes:
        (byte) eax = 10; // Assign(Cast([eax], byte, contraction=true), Constant(10))
        """
        destination_operand = self._lifter.lift(assignment.dest, is_aliased=is_aliased, parent=assignment)
        contraction_type = self._contraction_type(destination_operand.type, assignment.size * self.BYTE_SIZE)
        return UnaryOperation(OperationType.cast, [destination_operand], vartype=contraction_type, contraction=True)

    @staticmethod
    def _contraction_type(destination_type: Type, size: int) -> Type:
        """
        Return the type of the lowest size bits of a value of the given type.
        A resized struct or union, e.g. held in a register, is no type: the lowest part is its member at offset 0, or an integer.
        """
        if not isinstance(destination_type, ComplexType):
            return destination_type.resize(size)
        if isinstance(destination_type, (Struct, Class)):
            member = destination_type.get_member_by_offset(0)
            if member is not None and member.type.size == size:
                return member.type
        return Integer(size)

    def _lift_masked_operand(self, assignment: mediumlevelil.MediumLevelILSetVarField, is_aliased=False, **kwargs) -> BinaryOperation:
        """Lift the rhs value for subregister assignments (e.g. eax.ah = x <=> eax = (eax & 0xffff00ff) | (x << 8))."""
        return BinaryOperation(
            OperationType.bitwise_or,
            [
                BinaryOperation(
                    OperationType.bitwise_and,
                    [
                        self._lifter.lift(assignment.prev, parent=assignment, is_aliased=is_aliased),
                        Constant(
                            self._get_all_ones_mask_for_type(assignment.dest.var.type.width)
                            - (self._get_all_ones_mask_for_type(assignment.size) << (assignment.offset * self.BYTE_SIZE))
                        ),
                    ],
                    vartype=self._lifter.lift(assignment.src.expr_type, parent=assignment),
                ),
                BinaryOperation(
                    OperationType.left_shift,
                    [self._lifter.lift(assignment.src, parent=assignment), Constant(assignment.offset * self.BYTE_SIZE)],
                    vartype=self._lifter.lift(assignment.src.expr_type, parent=assignment),
                ),
            ],
            vartype=self._lifter.lift(assignment.expr_type, parent=assignment),
        )

    def _lift_mask_high(self, instruction: mediumlevelil.MediumLevelILSetVarField, **kwargs) -> BinaryOperation:
        """
        Lift an instruction masking the higher part of a value.
        e.g. eax.al = eax & 0x000000ff
        """
        return BinaryOperation(
            OperationType.bitwise_and,
            [op := self._lifter.lift(instruction.src, parent=instruction), Constant(self._get_all_ones_mask_for_type(instruction.size))],
            vartype=op.type.resize(instruction.size * self.BYTE_SIZE),
        )

    def _get_all_ones_mask_for_type(self, type_size: int, **kwargs) -> int:
        """Generate a bit mask for the given type_size."""
        return int(2 ** (type_size * self.BYTE_SIZE) - 1)

    def lift_split_assignment(self, assignment: mediumlevelil.MediumLevelILSetVarSplit, **kwargs) -> Assignment:
        """Lift an instruction writing to a register pair such as MUL instructions."""
        return Assignment(
            RegisterPair(
                high := self._lifter.lift(assignment.high, parent=assignment),
                low := self._lifter.lift(assignment.low, parent=assignment),
                vartype=high.type.resize((high.type.size + low.type.size)),
            ),
            self._lifter.lift(assignment.src, parent=assignment),
        )

    def lift_store_struct(self, instruction: mediumlevelil.MediumLevelILStoreStruct, **kwargs) -> Assignment:
        """Lift a MLIL_STORE_STRUCT_SSA instruction to pseudo (e.g. object->field = x)."""
        vartype = self._lifter.lift(instruction.dest.expr_type)
        struct_variable = self._lifter.lift(instruction.dest, is_aliased=True, parent=instruction)
        # like a struct member read (MLIL_LOAD_STRUCT), the pointer may point to a union or a non-struct type, e.g. void*
        member_name = f"field_{hex(instruction.offset)}".replace("-", "minus_")
        if isinstance(vartype, Pointer) and isinstance(vartype.type, (Struct, Class)):
            member_name = vartype.type.get_member_name_by_offset(instruction.offset)
        struct_member_access = MemberAccess(
            member_name=member_name,
            offset=instruction.offset,
            operands=[struct_variable],
            vartype=vartype,
            writes_memory=instruction.dest_memory,
        )
        src = self._lifter.lift(instruction.src)
        return Assignment(struct_member_access, src)

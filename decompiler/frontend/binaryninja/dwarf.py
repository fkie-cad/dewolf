"""Resolve DWARF source-variable names for lifted variables.

For a binary compiled with -g, DWARF records which machine location holds which
*source* variable. This module parses that information and, given a lifted
variable's provenance (source_type + storage + value_address), returns the name of
the C source variable occupying the same location where the value is live.

The matching is location based, not name based: DWARF identifies a variable by
where it lives (a stack slot, or a register over a range of addresses), so a
Binary Ninja / dewolf SSA variable is matched to its source variable by having
the same location - never by name (Binary Ninja's heuristic names are unrelated).

pyelftools is an optional dependency: if it is not installed, or the binary has
no DWARF, this resolver is inert and every lookup returns None.

Design: parsing (all elftools/ELF coupling) lives in `_DwarfParser`, which turns a
binary into a plain in-memory model (`DwarfFunction` -> `DwarfVariable` -> location
value objects). `DwarfVariableResolver` only queries that model, so the matching
logic is free of any DWARF-format or architecture knowledge.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass
from functools import lru_cache
from typing import Dict, FrozenSet, Iterator, List, Optional, Set, Tuple

from decompiler.structures.pseudo.expressions import SourceVariable

try:
    from elftools.dwarf.descriptions import describe_reg_name
    from elftools.dwarf.dwarf_expr import DWARFExprParser
    from elftools.dwarf.locationlists import BaseAddressEntry, LocationExpr, LocationParser
    from elftools.dwarf.ranges import BaseAddressEntry as RangeBaseAddressEntry
    from elftools.elf.elffile import ELFFile

    _DWARF_AVAILABLE = True
except ImportError:  # pragma: no cover - pyelftools is optional
    _DWARF_AVAILABLE = False

# CFA = SP-at-entry + return-address-slot-size, per architecture (translates the
# DWARF frame base DW_OP_call_frame_cfa to Binary Ninja's SP-at-entry convention).
_CFA_DELTA_BY_ARCH = {"x64": 8, "x86": 4}

# Frame-pointer register per architecture, used to match DW_OP_breg <fp> stack slots (see _decode_storage).
_FRAME_POINTER_BY_ARCH = {"x64": "rbp", "x86": "ebp"}

# Binary Ninja variable source-type names we can match against a DWARF location.
_STACK_SOURCE_TYPE = "StackVariableSourceType"
_REGISTER_SOURCE_TYPE = "RegisterVariableSourceType"

# DWARF expression opcodes (numeric, robust against op-name formatting).
_OP_ADDR = 0x03
_OP_ADDRX = 0xA1  # DWARF5 indexed address: operand is an index into .debug_addr
_OP_FBREG = 0x91
_OP_REG0, _OP_REG31 = 0x50, 0x6F
_OP_BREG0, _OP_BREG31 = 0x70, 0x8F
_OP_REGX = 0x90
_OP_BREGX = 0x92
_OP_IMPLICIT_VALUE = 0x9E
_OP_STACK_VALUE = 0x9F


@dataclass(frozen=True)
class LiftedLocation:
    """Where Binary Ninja says a lifted variable lives - the query a StorageLocation matches against."""

    is_stack: bool
    is_register: bool
    storage: int
    register_name: Optional[str]  # architecture register name, for register variables

    @classmethod
    def from_provenance(cls, provenance, resolve_register) -> LiftedLocation:
        """Build a LiftedLocation from a variable's provenance.

        :param provenance: the variable's VariableProvenance (must have a non-None storage)
        :param resolve_register: callable BN-register-index -> name, used only for register variables
        """
        is_register = provenance.source_type == _REGISTER_SOURCE_TYPE
        register_name = resolve_register(provenance.storage) if (is_register and resolve_register) else None
        return cls(provenance.source_type == _STACK_SOURCE_TYPE, is_register, provenance.storage, register_name)


class StorageLocation(ABC):
    """A single machine location a DWARF variable can occupy."""

    @abstractmethod
    def matches(self, lifted: LiftedLocation) -> bool:
        """Return True if a lifted variable at `lifted` occupies this location."""


@dataclass(frozen=True)
class StackSlot(StorageLocation):
    """A stack slot, as a signed offset in Binary Ninja's SP-at-entry convention."""

    bn_storage: int

    def matches(self, lifted: LiftedLocation) -> bool:
        return lifted.is_stack and lifted.storage == self.bn_storage


@dataclass(frozen=True)
class RegisterSlot(StorageLocation):
    """A register, identified by its architecture register name (e.g. 'rax')."""

    name: str

    def matches(self, lifted: LiftedLocation) -> bool:
        return lifted.is_register and lifted.register_name == self.name


class VariableLocation(ABC):
    """Where a source variable lives across its lifetime: fixed, or varying by address range."""

    @abstractmethod
    def storage_at(self, address: Optional[int]) -> Optional[StorageLocation]:
        """Return the storage location in effect at the DWARF address (or the fixed one), else None."""


@dataclass(frozen=True)
class FixedLocation(VariableLocation):
    """A variable that occupies one storage location for the whole function."""

    storage: StorageLocation

    def storage_at(self, address: Optional[int]) -> Optional[StorageLocation]:
        return self.storage


@dataclass(frozen=True)
class AddressRange:
    """A storage location valid over the half-open address range [low, high)."""

    low: int
    high: int
    storage: Optional[StorageLocation]


@dataclass(frozen=True)
class RangedLocation(VariableLocation):
    """A variable that moves between locations, each valid over an address range (a DWARF location list)."""

    ranges: Tuple[AddressRange, ...]

    def storage_at(self, address: Optional[int]) -> Optional[StorageLocation]:
        if address is None:
            return None
        for address_range in self.ranges:
            if address_range.storage is not None and address_range.low <= address < address_range.high:
                return address_range.storage
        return None


@dataclass(frozen=True)
class DwarfVariable:
    """A named source variable and the location(s) it occupies."""

    name: str
    location: VariableLocation
    scope: Optional[Tuple[AddressRange, ...]] = None  # address ranges of its innermost lexical block; None: whole function
    die_offset: Optional[int] = None  # offset of its DIE in .debug_info: unique per source variable

    @property
    def source(self) -> SourceVariable:
        return SourceVariable(self.name, self.die_offset)

    def in_scope(self, address: Optional[int]) -> bool:
        """Whether the variable is visible at the DWARF address (True if unknown, since it cannot be ruled out)."""
        if address is None or self.scope is None:
            return True
        return any(scope_range.low <= address < scope_range.high for scope_range in self.scope)


@dataclass(frozen=True)
class DwarfFunction:
    """A source function's entry address and its named local variables and parameters."""

    low_pc: int
    variables: Tuple[DwarfVariable, ...]
    parameters: Tuple[Optional[SourceVariable], ...] = ()  # formal parameters in declaration order (None for any unnamed one)
    name: Optional[str] = None
    # per parameter (parallel to `parameters`): its System V eightbyte classes, () if passed in memory, None if unclassifiable
    eightbytes: Tuple[Optional[Tuple[str, ...]], ...] = ()
    # the caller passes a hidden result pointer (aggregate returned in memory); None if the return type is not classifiable
    returns_in_memory: Optional[bool] = False


# Reference attributes carrying the name of a DIE with none of its own: a concrete instance of an
# inlined function (or its locals) links to the abstract DIE holding the name via DW_AT_abstract_origin;
# DW_AT_specification is the analogous split for declarations.
_NAME_ORIGIN_ATTRS = ("DW_AT_abstract_origin", "DW_AT_specification")


def _die_name(die, _seen: Optional[frozenset] = None) -> Optional[str]:
    """Return the decoded DW_AT_name of a DIE, following abstract-origin/specification links, or None."""
    name_attr = die.attributes.get("DW_AT_name")
    if name_attr is not None:
        return name_attr.value.decode()
    seen = (_seen or frozenset()) | {die.offset}  # guard against reference cycles in malformed DWARF
    for attr in _NAME_ORIGIN_ATTRS:
        if attr not in die.attributes:
            continue
        try:
            referenced = die.get_DIE_from_attribute(attr)
        except Exception:  # unresolvable reference: try the next link
            continue
        if referenced.offset not in seen:
            name = _die_name(referenced, seen)
            if name is not None:
                return name
    return None


# DW_AT_encoding values of DW_TAG_base_type used to classify parameter types.
_ATE_COMPLEX_FLOAT = 0x03
_ATE_FLOAT = 0x04

# System V classes of one eightbyte of an argument.
CLASS_INTEGER = "integer"
CLASS_SSE = "sse"


def _referenced_type(die):
    """The DIE that `die`'s DW_AT_type (followed through abstract origins) points at, or None."""
    owner = die
    seen = set()
    while owner is not None and owner.offset not in seen:
        seen.add(owner.offset)
        if "DW_AT_type" in owner.attributes:
            try:
                return owner.get_DIE_from_attribute("DW_AT_type")
            except Exception:
                return None
        owner = next((_resolve_link(owner, link) for link in _NAME_ORIGIN_ATTRS if link in owner.attributes), None)
    return None


def _resolve_link(die, link: str):
    try:
        return die.get_DIE_from_attribute(link)
    except Exception:
        return None


# Type DIEs that do not change how a value is passed.
_TRANSPARENT_TYPE_TAGS = (
    "DW_TAG_typedef",
    "DW_TAG_const_type",
    "DW_TAG_volatile_type",
    "DW_TAG_restrict_type",
    "DW_TAG_atomic_type",
)
_POINTER_TYPE_TAGS = ("DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type", "DW_TAG_ptr_to_member_type")
_AGGREGATE_TYPE_TAGS = ("DW_TAG_structure_type", "DW_TAG_union_type", "DW_TAG_class_type", "DW_TAG_array_type")


def _strip_type(type_die):
    """Follow typedefs and qualifiers to the type that determines how a value is passed."""
    for _ in range(64):  # bounded: malformed DWARF may contain cycles
        if type_die is None or type_die.tag not in _TRANSPARENT_TYPE_TAGS:
            return type_die
        type_die = _resolve_link(type_die, "DW_AT_type") if "DW_AT_type" in type_die.attributes else None
    return None


def _byte_size(type_die) -> Optional[int]:
    size = type_die.attributes.get("DW_AT_byte_size")
    return size.value if size is not None and isinstance(size.value, int) else None


class _Unclassified(Exception):
    """The value's layout cannot be classified (unknown type, VLA, C++ base classes, ...)."""


class _InMemory(Exception):
    """The value is passed in memory (contains long double, unaligned fields, ...)."""


def _array_count(array_die) -> Optional[int]:
    """Number of elements of an array type (product over its dimensions); 0 for a flexible array, None if not constant."""
    count = 1
    for subrange in array_die.iter_children():
        if subrange.tag != "DW_TAG_subrange_type":
            continue
        attributes = subrange.attributes
        if "DW_AT_count" in attributes:
            value = attributes["DW_AT_count"].value
        elif "DW_AT_upper_bound" in attributes:
            upper = attributes["DW_AT_upper_bound"].value
            lower = attributes["DW_AT_lower_bound"].value if "DW_AT_lower_bound" in attributes else 0
            value = upper - lower + 1 if isinstance(upper, int) and isinstance(lower, int) else None
        else:
            return 0  # flexible array member: occupies no bytes
        if not isinstance(value, int):
            return None
        count *= value
    return count


def _type_size(type_die) -> Optional[int]:
    """The size in bytes of a (stripped) type, computing it for arrays; None if unknown."""
    if type_die is None:
        return None
    size = _byte_size(type_die)
    if size is not None:
        return size
    if type_die.tag in _POINTER_TYPE_TAGS:
        return 8
    if type_die.tag == "DW_TAG_array_type":
        element = _strip_type(_referenced_type(type_die))
        count, element_size = _array_count(type_die), _type_size(element)
        return count * element_size if count is not None and element_size is not None else None
    return None


def _scalar_eightbytes(type_die) -> Tuple[str, ...]:
    """System V classes of a scalar type; raises _InMemory / _Unclassified."""
    tag = type_die.tag
    if tag in _POINTER_TYPE_TAGS or tag == "DW_TAG_enumeration_type":
        return (CLASS_INTEGER,)
    if tag != "DW_TAG_base_type":
        raise _Unclassified()
    size = _byte_size(type_die)
    encoding = type_die.attributes.get("DW_AT_encoding")
    encoding = encoding.value if encoding is not None else None
    if encoding == _ATE_FLOAT:
        if size in (4, 8):
            return (CLASS_SSE,)
        name = _die_name(type_die) or ""
        if size == 16 and "long double" in name:
            raise _InMemory()  # x87 class
        raise _Unclassified()  # e.g. __float128 (SSE + SSEUP)
    if encoding == _ATE_COMPLEX_FLOAT:
        if size == 8:
            return (CLASS_SSE,)
        if size == 16:
            return (CLASS_SSE, CLASS_SSE)
        raise _InMemory()  # complex long double
    if size is not None and size <= 8:
        return (CLASS_INTEGER,)
    if size == 16:
        return (CLASS_INTEGER, CLASS_INTEGER)  # __int128
    raise _Unclassified()


def _scalar_alignment(type_die, size: int) -> int:
    if type_die.tag == "DW_TAG_base_type":
        encoding = type_die.attributes.get("DW_AT_encoding")
        if encoding is not None and encoding.value == _ATE_COMPLEX_FLOAT:
            return max(size // 2, 1)
    return max(size, 1)


def _leaves(type_die, base: int, depth: int) -> Iterator[Tuple[int, Tuple[str, ...]]]:
    """Yield (byte offset, classes) of every scalar inside a type, flattening structs, unions and arrays."""
    if depth > 16:
        raise _Unclassified()
    type_die = _strip_type(type_die)
    if type_die is None:
        raise _Unclassified()
    tag = type_die.tag
    if tag in ("DW_TAG_structure_type", "DW_TAG_class_type", "DW_TAG_union_type"):
        is_union = tag == "DW_TAG_union_type"
        for member in type_die.iter_children():
            if member.tag == "DW_TAG_inheritance":
                raise _Unclassified()  # C++ base classes: not handled
            if member.tag != "DW_TAG_member":
                continue
            attributes = member.attributes
            if "DW_AT_declaration" in attributes or "DW_AT_external" in attributes:
                continue  # static member: not part of the object
            location = attributes.get("DW_AT_data_member_location")
            if location is not None and not isinstance(location.value, int):
                raise _Unclassified()  # location expression (old DWARF)
            offset = location.value if location is not None else None
            if "DW_AT_bit_size" in attributes:  # bit field: an integer in the eightbyte holding its first bit
                if "DW_AT_data_bit_offset" in attributes:
                    offset = attributes["DW_AT_data_bit_offset"].value // 8
                yield base + (offset or 0), (CLASS_INTEGER,)
                continue
            if offset is None:
                if not is_union:
                    raise _Unclassified()
                offset = 0
            yield from _leaves(_referenced_type(member), base + offset, depth + 1)
        return
    if tag == "DW_TAG_array_type":
        element = _strip_type(_referenced_type(type_die))
        count, element_size = _array_count(type_die), _type_size(element)
        if count is None or element_size is None or count > 16:
            raise _Unclassified()
        for index in range(count):
            yield from _leaves(element, base + index * element_size, depth + 1)
        return
    classes = _scalar_eightbytes(type_die)
    size = _type_size(type_die)
    if size is not None and base % _scalar_alignment(type_die, size):
        raise _InMemory()  # unaligned field (packed struct)
    yield base, classes


def _merge_class(first: Optional[str], second: str) -> str:
    """Merge two classes of one eightbyte: INTEGER wins over SSE."""
    if first is None or first == second:
        return second
    return CLASS_INTEGER


def _eightbytes(type_die) -> Optional[Tuple[str, ...]]:
    """The System V classes of the eightbytes a value of this type is passed in.

    () if it is passed in memory, None if the layout cannot be classified. Aggregates (struct, union,
    array) of at most 16 bytes are classified per eightbyte: INTEGER if any integer-class scalar lies
    in it, SSE if only float/double do; an aggregate larger than 16 bytes, or containing long double
    or unaligned fields, goes to memory.
    """
    type_die = _strip_type(type_die)
    if type_die is None:
        return None
    try:
        if type_die.tag not in _AGGREGATE_TYPE_TAGS:
            return _scalar_eightbytes(type_die)
        size = _type_size(type_die)
        if size is None:
            return None
        if size == 0:
            return ()  # empty struct (GNU C): occupies no register and no stack slot
        if size > 16:
            return ()
        classes: List[Optional[str]] = [None] * ((size + 7) // 8)
        for offset, leaf_classes in _leaves(type_die, 0, 0):
            for index, leaf_class in enumerate(leaf_classes):
                slot = offset // 8 + index
                if slot >= len(classes):
                    raise _Unclassified()
                classes[slot] = _merge_class(classes[slot], leaf_class)
        if any(leaf_class is None for leaf_class in classes):
            return None  # an eightbyte of pure padding: not handled
        return tuple(classes)
    except _InMemory:
        return ()
    except _Unclassified:
        return None


def _returns_in_memory(subprogram_die) -> Optional[bool]:
    """True if the function returns an aggregate in memory (the caller passes a hidden result pointer).

    Scalars (including long double, returned in x87 registers) never do. None if the returned aggregate
    cannot be classified, so it is unknown whether the first integer register carries the pointer.
    """
    return_type = _strip_type(_referenced_type(subprogram_die))
    if return_type is None or return_type.tag not in _AGGREGATE_TYPE_TAGS:
        return False
    eightbytes = _eightbytes(return_type)
    if eightbytes is None:
        return None
    return eightbytes == ()


def _parameters(die) -> Tuple[Optional[SourceVariable], ...]:
    """Return a subprogram's formal parameters in declaration order (None for any unnamed one).

    Direct DW_TAG_formal_parameter children only (never descending into lexical blocks), so the order
    lines up with the disassembler's parameter list. Consumed by
    DwarfVariableResolver.parameter_by_index, which names a parameter by its position; unnamed
    positions are kept as None so the index stays aligned with the disassembler's list.
    """
    return tuple(_source_of(child) for child in die.iter_children() if child.tag == "DW_TAG_formal_parameter")


def _parameter_eightbytes(die) -> Tuple[Optional[Tuple[str, ...]], ...]:
    """The System V eightbyte classes of each formal parameter, parallel to _parameters."""
    return tuple(_eightbytes(_referenced_type(child)) for child in die.iter_children() if child.tag == "DW_TAG_formal_parameter")


def _source_of(die) -> Optional[SourceVariable]:
    """The source variable a DIE describes (its name and DIE offset), or None if it has no name."""
    name = _die_name(die)
    return SourceVariable(name, die.offset) if name is not None else None


def _walk_locals(die) -> Iterator:
    """Yield the variable and parameter DIEs under a subprogram, descending into lexical blocks."""
    for child, _ in _walk_locals_with_blocks(die):
        yield child


def _walk_locals_with_blocks(die, blocks: Tuple = ()) -> Iterator:
    """Yield (DIE, enclosing block DIEs from outermost to innermost) for every variable and parameter.

    Blocks are lexical blocks and inlined functions: the locals of an inlined function live in this function's
    storage, within the address ranges of the inlined copy.
    """
    for child in die.iter_children():
        if child.tag in ("DW_TAG_variable", "DW_TAG_formal_parameter"):
            yield child, blocks
        elif child.tag in ("DW_TAG_lexical_block", "DW_TAG_inlined_subroutine"):
            yield from _walk_locals_with_blocks(child, blocks + (child,))


class _DwarfParser:
    """Turns a binary's DWARF into the in-memory model, isolating all elftools coupling."""

    def __init__(self, elf: ELFFile):
        self._dwarf = elf.get_dwarf_info()
        self._arch: str = elf.get_machine_arch()
        self._cfa_delta: int = _CFA_DELTA_BY_ARCH.get(self._arch, 8)
        self._frame_pointer: Optional[str] = _FRAME_POINTER_BY_ARCH.get(self._arch)
        self._image_base: int = self._elf_image_base(elf)
        self._location_parser = LocationParser(self._dwarf.location_lists())

    @staticmethod
    def _elf_image_base(elf: ELFFile) -> int:
        """The base address DWARF addresses are relative to: the lowest PT_LOAD segment vaddr (0 if none).

        For a PIE this is 0, while the disassembler maps the image at its own load address; the
        difference is the load bias applied when matching a global (see global_source). For a
        non-PIE the segment vaddrs are the final addresses, so this equals the load address and the
        bias is zero.
        """
        load_vaddrs = [segment["p_vaddr"] for segment in elf.iter_segments() if segment["p_type"] == "PT_LOAD"]
        return min(load_vaddrs) if load_vaddrs else 0

    def parse(self) -> Dict[int, DwarfFunction]:
        """Parse every named subprogram into a {entry address: DwarfFunction} model.

        Keyed by address, not name: two CUs may each have a static function with the same name.
        """
        functions: Dict[int, DwarfFunction] = {}
        for compilation_unit in self._dwarf.iter_CUs():
            expr_parser = DWARFExprParser(compilation_unit.structs)
            dwarf_version = compilation_unit["version"]
            loclist_base = self._compilation_unit_base(compilation_unit)
            for die in compilation_unit.iter_DIEs():
                function = self._parse_subprogram(die, expr_parser, dwarf_version, loclist_base)
                if function is not None:
                    functions[function.low_pc] = function
        return functions

    @staticmethod
    def _compilation_unit_base(compilation_unit) -> int:
        """The base address location-list offsets are relative to: the CU's DW_AT_low_pc (0 if absent).

        Offsets are relative to the compilation unit's base, not the enclosing function's; using the
        function's low_pc shifts every range and matches only the function that sits at the CU base.
        """
        low_pc = compilation_unit.get_top_DIE().attributes.get("DW_AT_low_pc")
        return low_pc.value if low_pc is not None else 0

    def _parse_subprogram(self, die, expr_parser, dwarf_version, loclist_base) -> Optional[DwarfFunction]:
        """Parse one DW_TAG_subprogram DIE into a DwarfFunction, or None if it is not a named function."""
        if die.tag != "DW_TAG_subprogram":
            return None
        low_pc = die.attributes.get("DW_AT_low_pc")
        name = _die_name(die)
        if low_pc is None or name is None:
            return None
        variables = tuple(self._parse_locals(die, expr_parser, dwarf_version, loclist_base))
        return DwarfFunction(low_pc.value, variables, _parameters(die), name, _parameter_eightbytes(die), _returns_in_memory(die))

    def _parse_locals(self, die, expr_parser, dwarf_version, loclist_base) -> Iterator[DwarfVariable]:
        """Yield the named local variables and parameters of a subprogram that have a resolvable location."""
        frame_base_register = self._frame_base_register(die, expr_parser)
        for local_die, blocks in _walk_locals_with_blocks(die):
            location = self._location_of(local_die, expr_parser, dwarf_version, loclist_base, frame_base_register)
            name = _die_name(local_die)
            if name is not None and location is not None:
                yield DwarfVariable(name, location, self._scope_of(blocks, loclist_base), local_die.offset)

    def _scope_of(self, blocks: Tuple, base_address: int) -> Optional[Tuple[AddressRange, ...]]:
        """The address ranges of the innermost lexical block that has any, or None (whole function).

        An unreadable block is skipped: the variable is then treated as visible in a wider scope, which
        can only add candidates and never hide one (an ambiguous lookup yields no name).
        """
        for block in reversed(blocks):
            ranges = self._block_ranges(block, base_address)
            if ranges:
                return ranges
        return None

    def _block_ranges(self, block, base_address: int) -> Optional[Tuple[AddressRange, ...]]:
        """The address ranges of a lexical block or inlined function (DW_AT_low_pc/DW_AT_high_pc or DW_AT_ranges), or None if absent/unreadable."""
        attributes = block.attributes
        try:
            if "DW_AT_low_pc" in attributes and "DW_AT_high_pc" in attributes:
                low, high = attributes["DW_AT_low_pc"].value, attributes["DW_AT_high_pc"]
                # DWARF4+: a non-address form of DW_AT_high_pc is the length, not the end address
                return (AddressRange(low, high.value if high.form == "DW_FORM_addr" else low + high.value, None),)
            if "DW_AT_ranges" in attributes and (range_lists := self._dwarf.range_lists()) is not None:
                ranges = []
                for entry in range_lists.get_range_list_at_offset(attributes["DW_AT_ranges"].value, cu=block.cu):
                    if isinstance(entry, RangeBaseAddressEntry):
                        base_address = entry.base_address
                    elif getattr(entry, "is_absolute", False):
                        ranges.append(AddressRange(entry.begin_offset, entry.end_offset, None))
                    else:
                        ranges.append(AddressRange(base_address + entry.begin_offset, base_address + entry.end_offset, None))
                return tuple(ranges) or None
        except Exception:
            return None
        return None

    def _frame_base_register(self, die, expr_parser) -> Optional[str]:
        """Return the register a subprogram's DW_AT_frame_base is expressed off, or None for a CFA frame base.

        DW_AT_frame_base takes one of two forms. DW_OP_call_frame_cfa (emitted by GCC) has no register:
        this returns None and DW_OP_fbreg offsets are taken relative to the CFA. DW_OP_reg<n> (emitted by
        clang, typically rbp) names a register: this returns its name and DW_OP_fbreg offsets are taken
        relative to it, exactly like a DW_OP_breg off the same register (see _frame_pointer_slot). An absent
        or non-register frame base uses the CFA convention.
        """
        frame_base_attr = die.attributes.get("DW_AT_frame_base")
        if frame_base_attr is None:
            return None
        try:
            opcodes = expr_parser.parse_expr(frame_base_attr.value)
        except Exception:
            return None
        if len(opcodes) != 1:
            return None
        operation = opcodes[0]
        if _OP_REG0 <= operation.op <= _OP_REG31:
            return describe_reg_name(operation.op - _OP_REG0, self._arch)
        if operation.op == _OP_REGX:
            return describe_reg_name(operation.args[0], self._arch)
        return None  # DW_OP_call_frame_cfa or anything else: use the CFA convention

    def _location_of(self, die, expr_parser, dwarf_version, loclist_base, frame_base_register) -> Optional[VariableLocation]:
        """Parse a variable's DW_AT_location into a VariableLocation, or None if it has no matchable storage.

        A DW_AT_location is either a single expression (one location for the whole function) or a
        location list (the variable moves between locations over address ranges, made absolute against the
        compilation-unit base address - see _compilation_unit_base).
        """
        location_attr = die.attributes.get("DW_AT_location")
        if location_attr is None or not self._location_parser.attribute_has_location(location_attr, dwarf_version):
            return None
        parsed_location = self._location_parser.parse_from_attribute(location_attr, dwarf_version, die=die)
        if isinstance(parsed_location, LocationExpr):
            storage = self._decode_storage(expr_parser.parse_expr(parsed_location.loc_expr), frame_base_register)
            return FixedLocation(storage) if storage is not None else None
        return RangedLocation(tuple(self._parse_ranges(parsed_location, expr_parser, loclist_base, frame_base_register)))

    def _parse_ranges(self, parsed_location, expr_parser, loclist_base, frame_base_register) -> Iterator[AddressRange]:
        """Yield the address ranges of a location list, resolving each range's storage descriptor."""
        base_address = loclist_base
        for entry in parsed_location:
            if isinstance(entry, BaseAddressEntry):
                base_address = entry.base_address
                continue
            if getattr(entry, "is_absolute", False):
                low, high = entry.begin_offset, entry.end_offset
            else:
                low, high = base_address + entry.begin_offset, base_address + entry.end_offset
            yield AddressRange(low, high, self._decode_storage(expr_parser.parse_expr(entry.loc_expr), frame_base_register))

    def _decode_storage(self, parsed_opcodes, frame_base_register: Optional[str] = None) -> Optional[StorageLocation]:
        """Decode a parsed DWARF location expression into a StorageLocation, or None if it has no matchable storage.

        Returns None for an empty expression, a computed/implicit value with no storage, or any form
        we do not match here (sp-relative breg, global, composite).
        """
        if not parsed_opcodes or any(op.op in (_OP_STACK_VALUE, _OP_IMPLICIT_VALUE) for op in parsed_opcodes):
            return None
        if len(parsed_opcodes) == 1:
            operation = parsed_opcodes[0]
            if operation.op == _OP_FBREG:
                # DW_OP_fbreg is relative to the subprogram's frame base. Off a register (clang's rbp) it is
                # identical to a DW_OP_breg off that register; off the CFA (GCC) it uses the CFA convention.
                if frame_base_register is not None:
                    return self._frame_pointer_slot(frame_base_register, operation.args[0])
                return StackSlot(operation.args[0] + self._cfa_delta)
            if _OP_REG0 <= operation.op <= _OP_REG31:
                return RegisterSlot(describe_reg_name(operation.op - _OP_REG0, self._arch))
            if operation.op == _OP_REGX:
                return RegisterSlot(describe_reg_name(operation.args[0], self._arch))
            if _OP_BREG0 <= operation.op <= _OP_BREG31:
                return self._frame_pointer_slot(describe_reg_name(operation.op - _OP_BREG0, self._arch), operation.args[0])
            if operation.op == _OP_BREGX:
                return self._frame_pointer_slot(describe_reg_name(operation.args[0], self._arch), operation.args[1])
        return None

    def _frame_pointer_slot(self, register_name: str, offset: int) -> Optional[StackSlot]:
        """A DW_OP_breg off the frame pointer as a StackSlot in BN's SP-at-entry convention, else None.

        With the standard prologue the frame pointer sits one pointer-slot (== _cfa_delta) below
        SP-at-entry, so frame_pointer + off is at SP-at-entry + (off - _cfa_delta). Off any other
        register (e.g. sp-relative) we do not track the per-address frame state, so it stays unmatched.
        """
        if self._frame_pointer is None or register_name != self._frame_pointer:
            return None
        return StackSlot(offset - self._cfa_delta)

    def parse_globals(self) -> Dict[int, SourceVariable]:
        """Parse every named variable at a fixed address into an {address: source variable} model.

        Covers file-scope globals and static locals alike - both are DW_TAG_variable DIEs whose
        DW_AT_location is a single DW_OP_addr; ordinary stack/register locals have other location
        forms and are skipped. Later definitions win on address collision (last write).
        """
        globals_by_address: Dict[int, SourceVariable] = {}
        for compilation_unit in self._dwarf.iter_CUs():
            expr_parser = DWARFExprParser(compilation_unit.structs)
            for die in compilation_unit.iter_DIEs():
                if die.tag != "DW_TAG_variable":
                    continue
                address = self._global_address(die, expr_parser, compilation_unit)
                source = _source_of(die)
                if address is not None and source is not None:
                    globals_by_address[address] = source
        return globals_by_address

    def _global_address(self, die, expr_parser, compilation_unit) -> Optional[int]:
        """The absolute address of a variable at a fixed location, else None.

        Handles the direct form (DW_OP_addr, operand is the address) and the DWARF5 indexed form
        (DW_OP_addrx, operand indexes .debug_addr and is resolved against the compilation unit).
        """
        location_attr = die.attributes.get("DW_AT_location")
        if location_attr is None or location_attr.form not in ("DW_FORM_exprloc", "DW_FORM_block1"):
            return None
        opcodes = expr_parser.parse_expr(location_attr.value)
        if len(opcodes) != 1:
            return None
        operation = opcodes[0]
        if operation.op == _OP_ADDR:
            return operation.args[0]
        if operation.op == _OP_ADDRX:
            try:
                return self._dwarf.get_addr(compilation_unit, operation.args[0])
            except Exception:  # missing/unreadable .debug_addr: treat as no fixed address
                return None
        return None


def _storages(location: VariableLocation) -> Iterator[StorageLocation]:
    """Every storage location a variable occupies at any point (its fixed location or each location-list entry)."""
    if isinstance(location, RangedLocation):
        return (address_range.storage for address_range in location.ranges if address_range.storage is not None)
    storage = location.storage_at(None)
    return iter(() if storage is None else (storage,))


class DwarfVariableResolver:
    """Matches lifted variables to their DWARF source-variable names by storage location."""

    def __init__(self, path: Optional[str]):
        """Parse the DWARF at path (if any); leave the resolver inert on any failure.

        :param path: filesystem path to the ELF binary, or None to build an inert resolver
        """
        self._functions: Dict[int, DwarfFunction] = {}  # {DWARF entry address: function}
        self._globals: Dict[int, SourceVariable] = {}  # {DWARF address: source variable}
        self.arch: Optional[str] = None  # pyelftools machine arch, e.g. 'x64'
        self._image_base: int = 0  # base the DWARF addresses are relative to (see _DwarfParser._elf_image_base)
        if _DWARF_AVAILABLE and path:
            try:
                self.arch = _parse_arch(path)
                self._functions = _parse_dwarf(path)
                self._image_base, self._globals = _parse_globals(path)
            except Exception as exc:  # never let ground-truth parsing break lifting
                logging.warning(f"DWARF parsing failed for {path}: {exc}")

    @classmethod
    @lru_cache(maxsize=None)
    def for_path(cls, path: Optional[str]) -> DwarfVariableResolver:
        """Return a resolver for the given binary path, parsed at most once per path."""
        return cls(path)

    @property
    def available(self) -> bool:
        """True if DWARF was parsed and at least one function's variables or a global is known."""
        return bool(self._functions or self._globals)

    def global_source(self, address: Optional[int], load_base: Optional[int] = None) -> Optional[SourceVariable]:
        """Return the DWARF source variable of the global variable at `address`, or None if unknown.

        :param address: the disassembler address of a lifted GlobalVariable
        :param load_base: the disassembler's image load address; when given, the load bias
            (load_base - the DWARF image base) is subtracted so a PIE mapped at a different address
            still lines up with the DWARF addresses, mirroring the function-address translation in
            _dwarf_address. When None the address is looked up as-is.
        """
        if address is None:
            return None
        if load_base is not None:
            address -= load_base - self._image_base
        return self._globals.get(address)

    def function_at(self, start: Optional[int], load_base: Optional[int] = None) -> Optional[DwarfFunction]:
        """The DWARF function at the disassembler's function start, or None; load_base as in global_source."""
        if start is None:
            return None
        if load_base is not None:
            start -= load_base - self._image_base
        return self._functions.get(start)

    def source(self, provenance, register_name=None, load_base: Optional[int] = None) -> Optional[SourceVariable]:
        """Return the C source variable matching a lifted variable's provenance, or None if none or several match."""
        sources = self.sources(provenance, register_name, load_base)
        return next(iter(sources)) if len(sources) == 1 else None  # several source variables match: ambiguous, no name

    def sources(self, provenance, register_name=None, load_base: Optional[int] = None) -> Set[SourceVariable]:
        """Return all C source variables matching a lifted variable's provenance.

        :param provenance: the variable's VariableProvenance (source_type, storage, value_address, function)
        :param register_name: callable BN-register-index -> name, for register variables
        :param load_base: the disassembler's image load address (see global_source)
        """
        if provenance is None or provenance.storage is None:
            return set()
        function = self.function_at(provenance.function, load_base)
        if function is None:
            return set()
        lifted = LiftedLocation.from_provenance(provenance, register_name)
        dwarf_address = self._dwarf_address(provenance, function.low_pc)
        sources = set()
        for variable in function.variables:
            storage = variable.location.storage_at(dwarf_address)
            if storage is not None and storage.matches(lifted) and variable.in_scope(dwarf_address):
                sources.add(variable.source)
        return sources

    def storage_sources(self, provenance, register_name=None, load_base: Optional[int] = None) -> FrozenSet[SourceVariable]:
        """Return all source variables DWARF places in the provenance's storage anywhere in the function (any address or scope)."""
        if provenance is None or provenance.storage is None:
            return frozenset()
        function = self.function_at(provenance.function, load_base)
        if function is None:
            return frozenset()
        lifted = LiftedLocation.from_provenance(provenance, register_name)
        return frozenset(
            variable.source for variable in function.variables if any(storage.matches(lifted) for storage in _storages(variable.location))
        )

    def parameter_by_index(
        self, function_start: int, index: int, parameter_count: int, load_base: Optional[int] = None
    ) -> Optional[SourceVariable]:
        """Return the DWARF source variable of the parameter at position `index`, or None.

        Names a parameter by its position rather than by a machine location: the disassembler resolves
        the calling convention, so its parameter list is in the same declaration order as the DWARF
        formal parameters and the index lines up. Returns None unless the DWARF and disassembler
        parameter counts agree (so the lists align) and the position is in range and named.
        """
        function = self.function_at(function_start, load_base)
        if function is None or len(function.parameters) != parameter_count:
            return None
        if 0 <= index < len(function.parameters):
            return function.parameters[index]
        return None

    @staticmethod
    def _dwarf_address(provenance, low_pc: int) -> Optional[int]:
        """Translate the address where the variable's value is live into the corresponding DWARF address, or None."""
        if provenance.value_address is None or provenance.function is None:
            return None  # location lists cannot match, fixed locations still can
        return provenance.value_address - (provenance.function - low_pc)  # BN address -> DWARF address


def _parse_arch(path: str) -> str:
    """The pyelftools machine architecture name of an ELF binary (e.g. 'x64')."""
    with open(path, "rb") as file_handle:
        return ELFFile(file_handle).get_machine_arch()


def _parse_dwarf(path: str) -> Dict[int, DwarfFunction]:
    """Open an ELF binary and parse its DWARF into the {entry address: DwarfFunction} model (empty if none)."""
    with open(path, "rb") as file_handle:
        elf_file = ELFFile(file_handle)
        if not elf_file.has_dwarf_info():
            return {}
        return _DwarfParser(elf_file).parse()


def _parse_globals(path: str) -> Tuple[int, Dict[int, SourceVariable]]:
    """Open an ELF binary and parse its DWARF into (image base, {global address: source variable}) (empty if none)."""
    with open(path, "rb") as file_handle:
        elf_file = ELFFile(file_handle)
        if not elf_file.has_dwarf_info():
            return 0, {}
        parser = _DwarfParser(elf_file)
        return parser._image_base, parser.parse_globals()

"""Module implementing variable lifting for the binaryninja observer lifer."""

from dataclasses import replace
from typing import Dict, List, Optional, Set, Tuple

from binaryninja import (
    FunctionParameter,
    MediumLevelILInstruction,
    MediumLevelILMemPhi,
    MediumLevelILVar,
    MediumLevelILVarAliased,
    MediumLevelILVarPhi,
    MediumLevelILVarSplitSsa,
    MediumLevelILVarSsa,
    SSAVariable,
)
from binaryninja import Variable as bVariable
from decompiler.frontend.binaryninja.parameter_sources import canonical_register
from decompiler.frontend.lifter import Handler
from decompiler.structures.pseudo import RegisterPair, SourceVariable
from decompiler.structures.pseudo import Variable as Variable
from decompiler.structures.pseudo import VariableProvenance


class VariableHandler(Handler):
    """Handler for binaryninja's variable objects."""

    def __init__(self, lifter):
        super().__init__(lifter)
        self._aliased_vars: Dict[int, Set[bVariable]] = {}  # function start -> its aliased variables
        self._storage_definitions: Dict[int, Dict[Tuple[str, int, int], SSAVariable]] = {}  # function start -> defined ssa variables

    def register(self):
        """Register the handler at the parent lifter."""
        self._lifter.HANDLERS.update(
            {
                bVariable: self.lift_variable,
                SSAVariable: self.lift_variable_ssa,
                FunctionParameter: self.lift_function_parameter,
                MediumLevelILVar: self.lift_variable_operation,
                MediumLevelILVarSsa: self.lift_variable_operation_ssa,
                MediumLevelILVarSplitSsa: self.lift_register_pair,
                MediumLevelILVarAliased: self.lift_variable_aliased,
            }
        )
        self._lifter.lift_variable = self.lift_variable
        self._lifter.lift_variable_ssa = self.lift_variable_ssa
        self._lifter.aliased_version_provenances = self.aliased_version_provenances

    def lift_variable(
        self, variable: bVariable, is_aliased: bool = True, parent: Optional[MediumLevelILInstruction] = None, **kwargs
    ) -> Variable:
        """Lift the given non-ssa variable, annotating the memory version of the parent instruction, if available."""
        if parent and not self._is_aliased(variable):
            # Binja keeps this variable in its own SSA (e.g. &x only passed to memset): use that version, not a memory version
            ssa_label, is_aliased = parent.get_ssa_var_version(variable), False
        else:
            ssa_label = parent.ssa_memory_version if parent else 0
        # &x is the SSA version x#ssa_label: give it that version's provenance
        ssa_variable = SSAVariable(variable, ssa_label) if parent else None
        return Variable(
            variable.name,
            self._lifter.lift(variable.type),
            ssa_label=ssa_label,
            is_aliased=is_aliased,
            provenance=self._variable_provenance(variable, ssa_variable),
        )

    def lift_function_parameter(self, variable: FunctionParameter) -> Variable:
        """Lift a function parameter variable used by function declaration and function pointers"""
        return Variable(variable.name, self._lifter.lift(variable.type))

    def lift_variable_ssa(self, variable: SSAVariable, is_aliased: bool = False, **kwargs) -> Variable:
        """Lift the given ssa variable by its name and its current version, stamping its provenance (see _variable_provenance)."""
        variable = self._defining_ssa_variable(variable)
        return Variable(
            variable.var.name,
            self._lifter.lift(variable.var.type),
            ssa_label=variable.version,
            is_aliased=is_aliased,
            provenance=self._variable_provenance(variable.var, variable),
        )

    def _defining_ssa_variable(self, variable: SSAVariable) -> SSAVariable:
        """Return the ssa variable whose definition holds the value of the given ssa variable.

        Binary Ninja numbers the SSA versions per storage location. When it splits a storage into several variables,
        a version may only be defined under the name of another variable of the same storage,
        e.g. rax_15#22 = f() and the use rax_16#22. Such a use refers to that definition.
        """
        try:
            definitions = self._definitions_by_storage(variable.var.function)
            key = (variable.var.source_type.name, variable.var.storage, variable.version)
        except AttributeError:  # variables without a function or ssa form, e.g. in tests
            return variable
        if self._is_aliased(variable.var):
            return variable
        return definitions.get(key, variable)

    def _definitions_by_storage(self, function) -> Dict[Tuple[str, int, int], SSAVariable]:
        """Map (source type, storage, version) to the defined non-aliased ssa variable of the function."""
        if function.start not in self._storage_definitions:
            ssa = function.mlil.ssa_form
            aliased = self._aliased(function)
            self._storage_definitions[function.start] = {
                (v.var.source_type.name, v.var.storage, v.version): v
                for v in ssa.ssa_vars
                if v.var not in aliased and ssa.get_ssa_var_definition(v) is not None
            }
        return self._storage_definitions[function.start]

    def _variable_provenance(self, bnv: bVariable, ssa_variable: Optional[SSAVariable] = None) -> Optional[VariableProvenance]:
        """Build provenance (storage location + DWARF source name) from a Binary Ninja variable.

        value_address is set only when ssa_variable is given (see _value_address); it stays None for
        the non-SSA case. Provenance is optional metadata: any failure returns None and never breaks lifting.

        Consumed by external tooling that maps dewolf variables to DWARF source variables using the
        variable NAME as a join key, so do not rename lifted variables without coordinating.
        """
        try:
            function = bnv.function.start if bnv.function else None
            source_type = bnv.source_type.name
            storage = bnv.storage
        except Exception:
            return None
        def_address, has_real_def, definition = None, False, None
        if ssa_variable is not None and bnv.function is not None:
            try:
                definition = bnv.function.mlil.ssa_form.get_ssa_var_definition(ssa_variable)
            except Exception:
                definition = None
            if definition is None and ssa_variable.version > 0 and self._is_aliased(bnv):
                # aliased versions written through memory (call, store, mem-phi) only have a memory definition
                definition = self._memory_definition(bnv.function, ssa_variable.version)
            if definition is not None:
                def_address, has_real_def = definition.address, True
            else:
                def_address = function  # version 0 / parameter: no defining instruction
        provenance = VariableProvenance(
            source_type=source_type,
            storage=storage,
            function=function,
            has_real_def=has_real_def,
            value_address=self._value_address(def_address, definition if has_real_def else None),
        )
        uses = self._use_addresses(bnv, ssa_variable, def_address, provenance.value_address)
        source, dwarf_ambiguous = self._resolve_source(provenance, bnv, uses)
        dwarf_storage_names = frozenset()
        if function is not None:  # no function: no DWARF function to look in
            try:
                dwarf_storage_names = self._lifter.dwarf.storage_sources(
                    provenance, self._lifter.bv.arch.get_reg_name, self._lifter.bv.start
                )
            except Exception:
                pass
        return replace(provenance.named(source, ("dwarf",)), dwarf_ambiguous=dwarf_ambiguous, dwarf_storage_names=dwarf_storage_names)

    def _value_address(self, def_address: Optional[int], definition) -> Optional[int]:
        """Return the first address at which the value defined at def_address is live.

        DWARF describes the state before an instruction executes, so a written value only exists from the
        next instruction on. Phis and parameters already hold their value at def_address.
        """
        if def_address is None:
            return None
        if definition is None or isinstance(definition, (MediumLevelILVarPhi, MediumLevelILMemPhi)):
            return def_address
        try:
            length = self._lifter.bv.get_instruction_length(def_address)
        except Exception:
            return None
        return def_address + length if length else None

    @staticmethod
    def _use_addresses(bnv: bVariable, ssa_variable: Optional[SSAVariable], def_address, value_address) -> List[int]:
        """Addresses of the instructions reading this SSA version; the value is in its storage right before each.

        Skipped: phi uses (the value only flows along an edge), uses in the defining instruction itself
        (there the storage still holds the previous value) and uses where the storage already holds another
        version (Binary Ninja may place a use after the instruction that actually reads it).
        """
        if ssa_variable is None or bnv.function is None:
            return []
        try:
            uses = bnv.function.mlil.ssa_form.get_ssa_var_uses(ssa_variable)
        except Exception:
            return []
        skip = {value_address} if def_address == value_address else {def_address, value_address}
        return sorted({use.address for use in uses if VariableHandler._holds_version(use, ssa_variable)} - skip)

    @staticmethod
    def _holds_version(use: MediumLevelILInstruction, ssa_variable: SSAVariable) -> bool:
        """Return whether the storage holds exactly this SSA version right before the (non-phi) use."""
        if isinstance(use, (MediumLevelILVarPhi, MediumLevelILMemPhi)):
            return False
        try:
            return use.get_ssa_var_version(ssa_variable.var) == ssa_variable.version
        except Exception:
            return False

    def aliased_version_provenances(self, function) -> Dict[Tuple[str, int], VariableProvenance]:
        """Provenance of each aliased variable at each memory version, also for versions only preprocessing creates."""
        try:
            ssa = function.mlil.ssa_form
            versions = {k for i in ssa.instructions for k in (i.ssa_memory_version, i.ssa_memory_version_after)}
            provenances = {(v.name, k): self._variable_provenance(v, SSAVariable(v, k)) for v in self._aliased(function) for k in versions}
        except Exception:
            return {}
        return {key: provenance for key, provenance in provenances.items() if provenance is not None}

    def _is_aliased(self, bnv: bVariable) -> bool:
        """Return whether the variable lives in memory, i.e. its SSA versions are memory versions."""
        try:
            return bnv.function is not None and bnv in self._aliased(bnv.function)
        except Exception:
            return False

    def _aliased(self, function) -> Set[bVariable]:
        if function.start not in self._aliased_vars:
            self._aliased_vars[function.start] = set(function.mlil.ssa_form.aliased_vars)
        return self._aliased_vars[function.start]

    @staticmethod
    def _memory_definition(function, version: int) -> Optional[MediumLevelILInstruction]:
        try:
            return function.mlil.ssa_form.get_ssa_memory_definition(version)
        except Exception:
            return None

    def _resolve_source(
        self, provenance: VariableProvenance, bnv: bVariable, uses: List[int] = ()
    ) -> Tuple[Optional[SourceVariable], bool]:
        """Look up the matching C source variable for this variable via DWARF, and whether several DWARF variables matched."""
        try:
            function = bnv.function
            if function is None:
                return None, False
            sources = self._dwarf_sources(provenance, uses)
            if len(sources) == 1:
                return next(iter(sources)), False
            by_index = self._parameter_source_by_index(provenance, bnv, function)
            if self._lifter.parameter_source.has_hidden_result_pointer(function.start):
                by_index = None  # positions are shifted by the hidden result pointer: only the ABI table is reliable
            by_abi = self._parameter_source_by_abi(provenance, function)
            source = by_index or by_abi
            if by_index is not None and by_abi is not None and by_index != by_abi:
                source = None  # the two entry-parameter sources disagree: no name
            return source, source is None and len(sources) > 1
        except Exception:
            return None, False

    def _dwarf_sources(self, provenance: VariableProvenance, uses: List[int]) -> Set[SourceVariable]:
        """Source variables DWARF places in the storage at value_address and at every use address.

        One value, so every address must agree: the result is the intersection of the matches. An address
        without any match is a DWARF gap and ignored; disagreeing addresses return all names (ambiguous).
        """
        matches = []
        for address in (provenance.value_address, *uses):
            sources = self._lifter.dwarf.sources(
                replace(provenance, value_address=address), self._lifter.bv.arch.get_reg_name, self._lifter.bv.start
            )
            if sources:
                matches.append(sources)
        if not matches:
            return set()
        return set.intersection(*matches) or set.union(*matches)

    def _parameter_source_by_index(self, provenance: VariableProvenance, bnv: bVariable, function) -> Optional[SourceVariable]:
        """Name a register parameter by its position among the function's parameters.

        Applies to register-typed parameters. Binary Ninja resolves the calling convention, so the
        parameter's index in function.parameter_vars lines up with the DWARF formal-parameter order and
        the position gives its source name. The parameter is identified by Binary Ninja variable
        equality, so this fires for the parameter itself and not for later reuses of the same register;
        the count-equality guard lives in DwarfVariableResolver.parameter_by_index.
        """
        if provenance.source_type != "RegisterVariableSourceType":
            return None
        parameters = list(function.parameter_vars)
        for index, parameter in enumerate(parameters):
            # BN equality distinguishes the parameter from later reuses of the same register (which
            # share its storage but are distinct variables), so this fires only for the parameter itself.
            if parameter == bnv:
                return self._lifter.dwarf.parameter_by_index(function.start, index, len(parameters), self._lifter.bv.start)
        return None

    def _parameter_source_by_abi(self, provenance: VariableProvenance, function) -> Optional[SourceVariable]:
        """Name a register at function entry (version 0, no real definition) by the System V register its DWARF parameter arrives in.

        Unlike the positional naming this does not need equal Binary Ninja and DWARF parameter counts.
        """
        if provenance.source_type != "RegisterVariableSourceType" or provenance.has_real_def or provenance.value_address is None:
            return None
        bv = self._lifter.bv
        register = canonical_register(bv.arch, bv.arch.get_reg_name(provenance.storage))
        return self._lifter.parameter_source.entry_parameter(function.start, register, function.name)

    def lift_variable_aliased(self, variable: MediumLevelILVarAliased, **kwargs) -> Variable:
        """Lift the given MediumLevelILVar_aliased operation."""
        return self._lifter.lift(variable.src, is_aliased=True, parent=variable)

    def lift_variable_operation(self, variable: MediumLevelILVar, **kwargs) -> Variable:
        """Lift the given MediumLevelILVar operation."""
        return self._lifter.lift(variable.src, parent=variable)

    def lift_variable_operation_ssa(self, variable: MediumLevelILVar, **kwargs) -> Variable:
        """Lift the given MediumLevelILVar_ssa operation."""
        return self._lifter.lift(variable.src, parent=variable)

    def lift_register_pair(self, pair: MediumLevelILVarSplitSsa, **kwargs) -> RegisterPair:
        """Lift register pair expression (e.g. eax:edx)."""
        return RegisterPair(
            high := self._lifter.lift(pair.high, parent=pair),
            low := self._lifter.lift(pair.low, parent=pair),
            vartype=high.type.resize((high.type.size + low.type.size)),
        )

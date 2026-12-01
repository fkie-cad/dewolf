"""Source-name inheritance: when a stage replaces a named variable, the replacement may take over its name.

Only Variable.provenance is set (not part of the identity, not printed), so no decompiler decision changes.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field, replace
from typing import Callable, DefaultDict, Dict, FrozenSet, Iterable, Iterator, List, Optional, Set, Tuple

from decompiler.structures.pseudo.expressions import DataflowObject, Expression, SourceVariable, Variable, VariableProvenance
from decompiler.structures.pseudo.instructions import Phi
from decompiler.structures.pseudo.operations import Call, OperationType, UnaryOperation

SsaKey = Tuple[str, Optional[int]]
NameChain = Tuple[SourceVariable, Tuple[str, ...]]  # (source variable, name_via)


def ssa_key(variable: Variable) -> SsaKey:
    """The SSA identity used for naming: name and ssa_label."""
    return variable.name, variable.ssa_label


def name_chain_of(variable: Variable) -> Optional[NameChain]:
    """(source variable, name_via) of the variable, or None if unnamed."""
    provenance = variable.provenance
    if provenance is None or provenance.source is None:
        return None
    return provenance.source, provenance.name_via


def is_name_target(expression: DataflowObject) -> bool:
    """A variable that may inherit a name: a plain, non-aliased local Variable."""
    # type() instead of isinstance: globals are named from DWARF by address in the lifter, register pairs by their halves
    return type(expression) is Variable and not expression.is_aliased


def iter_variable_occurrences(instructions: Iterable) -> Iterator[Variable]:
    """Every Variable object in the instructions, each object once.

    Phi.origin_block values are added: they may be other objects than the operands (e.g. after Phi.copy).
    Deduplicated by id, not ==: equal objects are separate occurrences that each need the provenance.
    """
    seen: Set[int] = set()
    for instruction in instructions:
        roots: List[DataflowObject] = [instruction]
        if isinstance(instruction, Phi):
            roots.extend(value for value in instruction.origin_block.values() if value is not None)
        for root in roots:
            for expression in root.subexpressions():
                if isinstance(expression, Variable) and id(expression) not in seen:
                    seen.add(id(expression))
                    yield expression


def collect_occurrences(instructions: Iterable) -> Dict[SsaKey, List[Variable]]:
    occurrences: Dict[SsaKey, List[Variable]] = defaultdict(list)
    for variable in iter_variable_occurrences(instructions):
        occurrences[ssa_key(variable)].append(variable)
    return occurrences


def provenance_with_source(base: Optional[VariableProvenance], source: SourceVariable, name_via: Tuple[str, ...]) -> VariableProvenance:
    """base named with the source variable, or a new provenance with only the name if there is no base."""
    return base.named(source, name_via) if base is not None else VariableProvenance.of_source(source, name_via)


def synthesized_version_provenance(
    key: SsaKey,
    existing: Dict[SsaKey, VariableProvenance],
    lifted: Dict[SsaKey, VariableProvenance],
    names: Set[SourceVariable],
    fallback: Optional[VariableProvenance],
) -> Optional[VariableProvenance]:
    """Provenance of an aliased SSA version created by mem-phi conversion or missing definitions, in this order:

    - the version already occurs in the cfg: its provenance;
    - the lifter's DWARF lookup at this memory version found a name: that provenance;
    - all named versions agree on one name: that name via ("coherence",), unless DWARF is ambiguous here
      or places several source variables in the storage;
    - otherwise unnamed.
    """
    if (provenance := existing.get(key)) is not None:
        return provenance
    unnamed = lifted.get(key)
    if unnamed is not None and unnamed.source_name is not None:
        return unnamed
    if unnamed is None and fallback is not None:  # another version's provenance: keep storage, drop its value_address and name
        unnamed = storage_only(fallback)
    if len(names) == 1 and not (unnamed is not None and (unnamed.dwarf_ambiguous or len(unnamed.dwarf_storage_names) > 1)):
        return provenance_with_source(unnamed, next(iter(names)), ("coherence",))
    return unnamed


def storage_only(provenance: VariableProvenance) -> VariableProvenance:
    """What another version of the same variable tells about this one: the storage, no name and no value_address."""
    return replace(provenance.named(None, ()), value_address=None, dwarf_ambiguous=False)


@dataclass
class AliasedVersionProvenances:
    """The provenances of the aliased SSA versions in the cfg, for the versions mem-phi conversion and missing definitions create."""

    existing: Dict[SsaKey, VariableProvenance] = field(default_factory=dict)  # named versions whose occurrences agree on one source
    sources: DefaultDict[str, Set[SourceVariable]] = field(default_factory=lambda: defaultdict(set))  # per name: sources of its versions
    storage: Dict[str, VariableProvenance] = field(default_factory=dict)  # per name: provenance of its smallest version
    conflicts: Set[SsaKey] = field(default_factory=set)  # versions whose occurrences have different sources

    @classmethod
    def collect(cls, aliased_variables: Iterable[Variable]) -> AliasedVersionProvenances:
        versions = cls()
        per_version: DefaultDict[SsaKey, List[VariableProvenance]] = defaultdict(list)
        # sorted: the storage fallback is the smallest version, not whichever the set yields first
        for variable in sorted(aliased_variables, key=version_order):
            if variable.provenance is None:
                continue
            per_version[ssa_key(variable)].append(variable.provenance)
            if variable.provenance.source is not None:
                versions.sources[variable.name].add(variable.provenance.source)
            if variable.name not in versions.storage:
                versions.storage[variable.name] = variable.provenance
        for key, provenances in per_version.items():
            named = [provenance for provenance in provenances if provenance.source is not None]
            if len({provenance.source for provenance in named}) > 1:
                versions.conflicts.add(key)
            elif named:
                versions.existing[key] = named[0]
        return versions

    def provenance_of(self, variable: Variable, lifted: Dict[SsaKey, VariableProvenance]) -> Optional[VariableProvenance]:
        """Provenance for a new occurrence of an aliased SSA version, see synthesized_version_provenance."""
        key = ssa_key(variable)
        fallback = self.storage.get(variable.name)
        if key in self.conflicts:  # its occurrences in the cfg disagree: no name
            if (unnamed := lifted.get(key)) is not None:
                return unnamed.named(None, ())
            return storage_only(fallback) if fallback is not None else None
        return synthesized_version_provenance(key, self.existing, lifted, self.sources.get(variable.name, set()), fallback)


def version_order(variable: Variable) -> Tuple[int, str]:
    """Deterministic order of the versions of a variable: by ssa_label, then type."""
    return (-1 if variable.ssa_label is None else variable.ssa_label), str(variable.type)


def pick_chain(chains: Iterable[Tuple[str, ...]]) -> Tuple[str, ...]:
    """Prefer a chain with a 'dwarf' root, then the shortest one (deterministic)."""
    return min(chains, key=lambda chain: (chain[:1] != ("dwarf",), len(chain), chain))


class NameCandidates:
    """Name candidates per SSA variable; named only if all candidates agree."""

    def __init__(self):
        self._candidates: DefaultDict[SsaKey, Set[NameChain]] = defaultdict(set)

    def add(self, target: SsaKey, name_chain: NameChain) -> None:
        self._candidates[target].add(name_chain)

    def __bool__(self) -> bool:
        return bool(self._candidates)

    def resolve(self) -> Dict[SsaKey, NameChain]:
        return {target: name_chain for target, candidates in self._candidates.items() if (name_chain := resolve_candidates(candidates))}

    def conflicts(self) -> Set[SsaKey]:
        """Targets whose candidates disagree."""
        return {target for target, candidates in self._candidates.items() if len({name for name, _ in candidates}) > 1}


def resolve_candidates(candidates: Iterable[NameChain]) -> Optional[NameChain]:
    """The one source variable of the candidates with its chain, or None if there is none or several."""
    candidates = list(candidates)
    names = {name for name, _ in candidates}
    if len(names) != 1:
        return None
    (name,) = names
    return name, pick_chain(chain for _, chain in candidates)


def apply_names(instructions: Iterable, names: Dict[SsaKey, NameChain], blocked: Iterable[SsaKey] = ()) -> List[SsaKey]:
    """Set each name on all occurrences of the SSA variable and return the keys named.

    Skipped: variables already named, no name targets, blocked (known conflicts) or DWARF-ambiguous.
    """
    if not names:
        return []
    occurrences = collect_occurrences(instructions)
    blocked = set(blocked)
    named: List[SsaKey] = []
    for key, (source, chain) in names.items():
        if key in blocked:
            continue
        instances = occurrences.get(key, [])
        if not instances or not all(is_name_target(instance) for instance in instances):
            continue
        if any(name_chain_of(instance) is not None for instance in instances):
            continue
        if any(instance.provenance is not None and instance.provenance.dwarf_ambiguous for instance in instances):
            continue  # DWARF saw several source variables here
        base = next((instance.provenance for instance in instances if instance.provenance is not None), None)
        provenance = provenance_with_source(base, source, chain)
        for instance in instances:
            instance.provenance = provenance
        named.append(key)
    return named


def is_registrable_value(expression: Expression) -> bool:
    """Whether the value is the same wherever it appears: no aliased / global variable, dereference, address-of or call."""
    for sub in expression.subexpressions():
        # type(): a GlobalVariable lives in memory (may change between uses); RegisterPairs are left out like in is_name_target
        if isinstance(sub, Variable) and (sub.is_aliased or type(sub) is not Variable):
            return False
        if isinstance(sub, Call):
            return False
        if isinstance(sub, UnaryOperation) and sub.operation in (OperationType.dereference, OperationType.address):
            return False
    return True


class PropagatedValueRegistry:
    """Per task: the copies of E that expression propagation inserted for `x = E`, each registered as "the value of x".

    Keyed by object id, so later in-place changes keep the entry and equal expressions that never stood for x
    do not match; the objects are kept alive so ids are not reused. One object may stand for several variables.

    `names`: the (source variable, name_via) of each replaced variable, for CSE.
    """

    def __init__(self):
        self._entries: Dict[int, Tuple[DataflowObject, FrozenSet[SsaKey]]] = {}
        self.names: Dict[SsaKey, NameChain] = {}

    def __len__(self) -> int:
        return len(self._entries)

    def register(self, expression: DataflowObject, replaced: Iterable[SsaKey]) -> None:
        replaced = frozenset(replaced) | self.replaced_variables_of(expression)
        if replaced:
            self._entries[id(expression)] = (expression, replaced)

    def replaced_variables_of(self, expression: DataflowObject) -> FrozenSet[SsaKey]:
        entry = self._entries.get(id(expression))
        return entry[1] if entry is not None and entry[0] is expression else frozenset()

    def transfer(self, original: DataflowObject, copy: DataflowObject) -> None:
        """Register every subexpression of copy whose structural counterpart in original is registered."""
        if not self._entries:
            return
        for orig_sub, copy_sub in zip(original.subexpressions(), copy.subexpressions()):
            if replaced := self.replaced_variables_of(orig_sub):
                self.register(copy_sub, replaced)

    def same_value(self, replacee: DataflowObject, replacement: DataflowObject) -> None:
        """replacement is a value-preserving rewrite of replacee: it stands for the same variables."""
        if self._entries and replacement is not replacee and (replaced := self.replaced_variables_of(replacee)):
            self.register(replacement, replaced)

    def name_candidates_of(self, occurrences: Iterable[DataflowObject], vanished: Callable[[SsaKey], bool]) -> List[NameChain]:
        """Names of the eliminated variables whose registered values are among the occurrences."""
        result = []
        for occurrence in occurrences:
            for replaced in self.replaced_variables_of(occurrence):
                if vanished(replaced) and (name_chain := self.names.get(replaced)) is not None:
                    result.append(name_chain)
        return result


@dataclass
class SourceNameState:
    """Source-name metadata of one task, shared by the stages; it does not influence the decompiler."""

    aliased_versions: Dict[Tuple[str, int], VariableProvenance] = field(default_factory=dict)  # lifter's lookup per memory version
    propagated: PropagatedValueRegistry = field(default_factory=PropagatedValueRegistry)  # values propagation substituted, for CSE
    conflicts: Set[SsaKey] = field(default_factory=set)  # conflicting candidates in some stage: no later stage names them


def source_name_state(task) -> Optional[SourceNameState]:
    """The task's SourceNameState, or None (e.g. a mocked task in tests)."""
    state = getattr(task, "source_names", None)
    return state if isinstance(state, SourceNameState) else None

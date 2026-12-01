#!/usr/bin/env python3
"""Report how dewolf's post-out-of-SSA variables match the C source variables.

Runs the dewolf pipeline up to and including out-of-SSA translation, then for each renamed
variable reports the lifted (pre-rename) SSA variable and the source it was matched to:
  * a C source variable name recovered from DWARF (``variable.provenance.source_name``), or
  * for read-only globals (string literals / const data), the constant value itself.

One out-of-SSA name (e.g. ``var_1``) merges a whole renaming class of SSA variables, and each
occurrence keeps the provenance of the specific SSA variable it replaced. The unit of record is
therefore the (output name, lifted SSA variable) pair, so a name mapping to several source
variables (an *over-merge*) stays visible instead of being collapsed to its first occurrence.

It also emits two code snapshots so the reported variables can be read in context and provenance
propagation can be inspected: the CFG after preprocessing (each line annotated with the DWARF
source names, once lifting and preprocessing have propagated them) and the CFG after out-of-SSA
(each line annotated with the SSA origin of its variables).

The binary must be compiled with -g (that is where the source names come from). The variable
matching, tallies, and collisions are printed to the terminal; the full results (including the
code snapshots and CFG edges, which are not printed) are written to a JSON file.

JSON output: ``{"binary": <path>, "functions": {<name>: <entry>}}`` with exactly one entry per
function, every entry sharing the same keys so the file is uniform to parse:
  * ``status``:  ``"success"`` (analyzed) | ``"failed"`` (pipeline failed at a stage) |
    ``"decompilation-error"`` (decompiler.run raised) | ``"parsing-error"`` (building the report raised)
  * ``message``: ``null`` when status is ``"success"``, otherwise why the function was skipped
  * ``report``:  the analysis (matches, tallies, over-/under-merges, conflicts, code snapshots,
    edges) when status is ``"success"``, otherwise ``null``

Merge-quality metrics per certainty level (``metrics`` per function and in total) are described in
README_DWARF.md, section 4.

Usage (dewolf venv, binaryninja importable, cwd = dewolf repo):
  python3 report_variable_matching.py BINARY [fn1,fn2,...] [output.json] [-q/--quiet] [--mechanisms dwarf,cse]

Pass -q/--quiet to suppress all terminal output (still writes the JSON) - useful for larger
evaluations. To view any field (including the code snapshots and edges) back out of the JSON
afterwards, use the standalone inspect_report.py (no dewolf/binaryninja needed):
  python3 inspect_report.py REPORT.json [-f fn1,fn2,...] [--fields variables,code,edges,tally,collisions]

Layering (outer depends on inner; dewolf types confined to the layers that need them):
  domain -> classification/collection -> analysis -> infrastructure -> presentation -> CLI
"""

from __future__ import annotations

import argparse
import json
import logging
from collections import defaultdict
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from itertools import combinations
from typing import Any, Callable, DefaultDict, Dict, FrozenSet, Iterable, Iterator, List, Set, Tuple

from decompiler.frontend.binaryninja.frontend import BinaryninjaFrontend
from decompiler.pipeline.default import CFG_STAGES
from decompiler.pipeline.pipeline import PREPROCESSING_STAGES, DecompilerPipeline
from decompiler.pipeline.ssa.outofssatranslation import OutOfSsaTranslation
from decompiler.structures.graphs.branches import SwitchCase
from decompiler.structures.graphs.cfg import ControlFlowGraph
from decompiler.structures.interferencegraph import InterferenceGraph
from decompiler.structures.pseudo import Constant, GlobalVariable, Instruction, Variable
from decompiler.task import DecompilerTask
from decompiler.util.options import Options

# --------------------------------------------------------------------------------------------- #
# Domain model (pure data; no dewolf/IO dependencies)
# --------------------------------------------------------------------------------------------- #


class MatchKind(Enum):
    """How a variable was matched to its source."""

    DWARF_LOCAL = "dwarf-local"  # matched to a DWARF source local/parameter via provenance
    DWARF_GLOBAL = "dwarf-global"  # matched to a DWARF global variable by address
    CONST_STRING = "const-string"  # read-only global; the constant value is the ground truth
    UNMATCHED = "unmatched"  # no source could be attributed


@dataclass(frozen=True)
class VariableMatch:
    """A single (output name, lifted SSA variable) -> source attribution."""

    variable: str  # output (post-out-of-SSA) variable name
    lifted: str | None  # "name#ssa_label" of the SSA variable this occurrence replaced
    source: str | None  # matched source variable / constant value (None if unmatched)
    kind: MatchKind


@dataclass(frozen=True)
class CodeLine:
    """One instruction plus a per-variable annotation.

    ``annotations`` maps a variable name to the distinct tags describing it on this line. The tag
    meaning depends on the snapshot: DWARF source names for the lifted code, SSA origins
    ("name#label") for the post-out-of-SSA code. A name can carry several tags (e.g. a self-update
    var_1 = var_1 + 1 standing for two SSA versions).
    """

    text: str
    annotations: Dict[str, List[str]]


@dataclass(frozen=True)
class CodeBlock:
    """A basic block: its address and its annotated instruction lines."""

    address: int
    lines: List[CodeLine]


@dataclass(frozen=True)
class CfgEdge:
    """A control-flow edge between two basic blocks (identified by their addresses)."""

    source: int  # source block address
    sink: int  # sink block address
    condition: str  # BasicBlockEdgeCondition value: unconditional | true | false | indirect | switch
    cases: List[str] | None = None  # switch case constants, only for switch edges


@dataclass
class KindTally:
    """Matched/total counts for one MatchKind."""

    matched: int = 0
    total: int = 0


@dataclass
class FunctionReport:
    """The full matching result for one function, plus derived analyses."""

    name: str
    matches: List[VariableMatch]
    code_preprocessed: List[CodeBlock]  # CFG after preprocessing; lines annotated with DWARF source names
    code: List[CodeBlock]  # post-out-of-SSA CFG; lines annotated with SSA origins
    edges: List[CfgEdge]
    metrics: "FunctionMetrics | None" = None  # merge-quality metrics per certainty level

    @property
    def matched(self) -> int:
        """Number of records that were attributed to a source (over all kinds)."""
        return sum(1 for match in self.matches if match.source is not None)

    @property
    def total(self) -> int:
        """Number of (output name, lifted SSA variable) records in this function."""
        return len(self.matches)

    _KIND_PRIORITY = (MatchKind.DWARF_LOCAL, MatchKind.DWARF_GLOBAL, MatchKind.CONST_STRING, MatchKind.UNMATCHED)

    def tally_by_kind(self) -> DefaultDict[MatchKind, KindTally]:
        """Matched/total per kind at the SSA-variable granularity (one record per lifted SSA
        variable), so the renaming score (dwarf-local) is not diluted by trivially-matched string
        constants (const-string) or globals (dwarf-global).

        This is the fine-grained view: it asks how well provenance propagated across SSA versions,
        counting each SSA variable an out-of-SSA name merged. It understates how well the *final*
        variables map to sources, because out-of-SSA coalesces register copies and other nameless
        intermediates - which were never source variables - into a named variable; see
        tally_by_output_name() for the output-variable view.
        """
        tallies: DefaultDict[MatchKind, KindTally] = defaultdict(KindTally)
        for match in self.matches:
            tallies[match.kind].total += 1
            if match.source is not None:
                tallies[match.kind].matched += 1
        return tallies

    def tally_by_output_name(self) -> DefaultDict[MatchKind, KindTally]:
        """Matched/total per kind at the output-variable granularity: one out-of-SSA name counted
        once, matched if *any* SSA variable merged into it carries a source.

        This is the recall view - "does the final decompiled variable correspond to a source
        variable" - and is the fairer renaming score: out-of-SSA copies stuff through registers and
        renames it, so a single named variable legitimately absorbs several nameless intermediates;
        the per-SSA-variable tally would score each of those as a miss. A name that merges *different*
        sources still counts as one matched name here (recall), and the resulting imprecision is
        reported separately by overmerged(). Each name is bucketed under the highest-priority kind
        among its matched records, or UNMATCHED if none matched.
        """
        by_name: DefaultDict[str, List[VariableMatch]] = defaultdict(list)
        for match in self.matches:
            by_name[match.variable].append(match)
        tallies: DefaultDict[MatchKind, KindTally] = defaultdict(KindTally)
        for group in by_name.values():
            kind = self._representative_kind(group)
            tallies[kind].total += 1
            if kind is not MatchKind.UNMATCHED:
                tallies[kind].matched += 1
        return tallies

    @classmethod
    def _representative_kind(cls, group: List[VariableMatch]) -> MatchKind:
        """The kind an output name is bucketed under: the highest-priority kind among its matched
        records, or UNMATCHED when the name has no matched record at all."""
        matched_kinds = {match.kind for match in group if match.source is not None}
        for kind in cls._KIND_PRIORITY:
            if kind in matched_kinds:
                return kind
        return MatchKind.UNMATCHED

    def initial_matching(self) -> Dict[str, List[str]]:
        """The DWARF source name(s) attached to each variable right after preprocessing, before the
        CFG stages rewrite variables. Recovered from the code_preprocessed annotations (already in the
        report), so comparing it to the final matching shows what the pipeline dropped on the way to
        out-of-SSA."""
        matching: DefaultDict[str, Set[str]] = defaultdict(set)
        for block in self.code_preprocessed:
            for line in block.lines:
                for variable, sources in line.annotations.items():
                    matching[variable].update(sources)
        return {variable: sorted(sources) for variable, sources in sorted(matching.items())}

    def overmerged(self) -> Dict[str, List[str]]:
        """Output names that map to several sources via *different* SSA variables (over-merge).

        The renamer grouped SSA variables that DWARF says are different source variables - a
        precision error. The differing sources must come from distinct lifted SSA variables; the
        same SSA variable resolving to several sources is a conflict (see conflicts()), not an
        over-merge, so it is excluded here.
        """
        sources = self._grouped(key=lambda match: match.variable, value=lambda match: match.source or "")
        lifted = self._grouped(key=lambda match: match.variable, value=lambda match: match.lifted or "")
        return {variable: sorted(names) for variable, names in sources.items() if len(names) > 1 and len(lifted[variable]) > 1}

    def conflicts(self) -> Dict[str, List[str]]:
        """One SSA variable ("output name (lifted)") attributed to more than one source.

        The same lifted SSA variable resolved to several source names - an ambiguity we cannot
        resolve, distinct from an over-merge (which is *different* SSA variables merged into one
        name). Should not normally happen; recorded so a bulk run surfaces it instead of hiding it.
        """
        grouped = self._grouped(key=lambda match: f"{match.variable} ({match.lifted})", value=lambda match: match.source or "")
        return {identity: sorted(names) for identity, names in grouped.items() if len(names) > 1}

    def undermerged(self) -> Dict[str, List[str]]:
        """Source variables spread across more than one output name (under-merge / over-split).

        The dual of overmerged: the renamer failed to unify SSA variables that DWARF says are the
        same source variable, so one source name appears under several out-of-SSA names - a recall
        error.
        """
        grouped = self._grouped(key=lambda match: match.source or "", value=lambda match: match.variable)
        return {source: sorted(names) for source, names in grouped.items() if len(names) > 1}

    def _grouped(self, key: Callable[[VariableMatch], str], value: Callable[[VariableMatch], str]) -> DefaultDict[str, Set[str]]:
        """Group DWARF-local matched matches by key(match), collecting the distinct value(match)s.

        Restricted to DWARF locals: a source that is a repeated string constant living under two
        globals is not a split variable, so it must not count as a collision.
        """
        grouped: DefaultDict[str, Set[str]] = defaultdict(set)
        for match in self.matches:
            if match.kind is MatchKind.DWARF_LOCAL and match.source is not None:
                grouped[key(match)].add(value(match))
        return grouped


# --------------------------------------------------------------------------------------------- #
# Merge-quality metrics (pure functions on plain data; see README_DWARF.md, section 4)
# --------------------------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Level:
    """A certainty level: a name counts if every mechanism of its chain is in ``mechanisms``."""

    name: str
    mechanisms: FrozenSet[str]

    def admits(self, via: Tuple[str, ...]) -> bool:
        return bool(via) and set(via) <= self.mechanisms


_L1 = frozenset({"dwarf"})
_L2 = _L1 | {"propagation", "cse"}
_L3 = _L2 | {"coherence"}
_L4 = _L3 | {"copy"}
_L5 = _L4 | {"identity"}
DEFAULT_LEVELS: Tuple[Level, ...] = (
    Level("L1 observed", _L1),
    Level("L2 +inherited", _L2),
    Level("L3 +coherence", _L3),
    Level("L4 +copy (value of)", _L4),
    Level("L5 +identity", _L5),
)


@dataclass(frozen=True)
class Unit:
    """One SSA variable: its id ("name#label"), output name after out-of-SSA, and source label."""

    id: str
    output: str
    source: str | None = None
    via: Tuple[str, ...] = ()


def format_chain(via: Tuple[str, ...]) -> str:
    """Compact rendering of a chain, e.g. ``dwarf>propagation``."""
    return ">".join(via)


def first_level(via: Tuple[str, ...], levels: Iterable[Level] = DEFAULT_LEVELS) -> str:
    """The first (most certain) level that admits a name with this chain."""
    return next((level.name for level in levels if level.admits(via)), "-")


def labeled_units(units: Iterable[Unit], level: Level) -> List[Unit]:
    """The units that carry a source name admitted by ``level``, sorted by id."""
    return sorted((unit for unit in units if unit.source is not None and level.admits(unit.via)), key=lambda unit: unit.id)


def _ratio(numerator: float, denominator: float) -> float | None:
    return numerator / denominator if denominator else None


@dataclass(frozen=True)
class ErrorPair:
    """FP (different source, same output name) or FN (same source, different output names)."""

    kind: str  # "FP" | "FN"
    a: Unit
    b: Unit
    interfering: bool  # both SSA variables are live at the same time


@dataclass
class LevelMetrics:
    """Pair counts of one level (for one function, or summed over functions)."""

    level: str
    units: int = 0  # all SSA-variable units
    labeled: int = 0  # units labeled at this level
    sources: int = 0  # distinct source names among the labeled units (summed per function)
    tp: int = 0
    fp: int = 0
    fn: int = 0
    fn_interfering: int = 0  # FN pairs that interfere, left out of the achievable recall

    @property
    def precision(self) -> float | None:
        return _ratio(self.tp, self.tp + self.fp)

    @property
    def recall(self) -> float | None:
        return _ratio(self.tp, self.tp + self.fn)

    @property
    def recall_achievable(self) -> float | None:
        return _ratio(self.tp, self.tp + self.fn - self.fn_interfering)

    @property
    def f1(self) -> float | None:
        return _ratio(2 * self.tp, 2 * self.tp + self.fp + self.fn)

    @property
    def f1_achievable(self) -> float | None:
        return _ratio(2 * self.tp, 2 * self.tp + self.fp + self.fn - self.fn_interfering)

    def add(self, other: LevelMetrics) -> None:
        for name in ("units", "labeled", "sources", "tp", "fp", "fn", "fn_interfering"):
            setattr(self, name, getattr(self, name) + getattr(other, name))

    def to_dict(self) -> Dict[str, Any]:
        names = ("level", "units", "labeled", "sources", "tp", "fp", "fn", "fn_interfering")
        names += ("precision", "recall", "recall_achievable", "f1", "f1_achievable")
        return {name: getattr(self, name) for name in names}


def pairwise_errors(labeled: List[Unit], interference: Set[FrozenSet[str]] | None) -> Tuple[int, List[ErrorPair]]:
    """(#TP pairs, FP and FN pairs) over all unordered pairs of the given units."""
    tp = 0
    errors: List[ErrorPair] = []
    for a, b in combinations(labeled, 2):
        same_source, same_output = a.source == b.source, a.output == b.output
        interfering = interference is not None and frozenset((a.id, b.id)) in interference
        if same_source and same_output:
            tp += 1
        elif same_output:
            errors.append(ErrorPair("FP", a, b, interfering))
        elif same_source:
            errors.append(ErrorPair("FN", a, b, interfering))
    return tp, errors


def level_metrics(units: List[Unit], level: Level, interference: Set[FrozenSet[str]] | None) -> Tuple[LevelMetrics, List[ErrorPair]]:
    """All counts of one level for one function, plus its FP/FN pairs."""
    labeled = labeled_units(units, level)
    tp, errors = pairwise_errors(labeled, interference)
    metrics = LevelMetrics(
        level=level.name,
        units=len(units),
        labeled=len(labeled),
        sources=len({unit.source for unit in labeled}),
        tp=tp,
        fp=sum(1 for error in errors if error.kind == "FP"),
        fn=sum(1 for error in errors if error.kind == "FN"),
        fn_interfering=sum(1 for error in errors if error.kind == "FN" and error.interfering),
    )
    return metrics, errors


def error_to_dict(error: ErrorPair, levels: Iterable[Level]) -> Dict[str, Any]:
    """An error pair with the chain of both names and the first level at which the pair counts."""
    in_levels = [level.name for level in levels if level.admits(error.a.via) and level.admits(error.b.via)]
    side = lambda unit: {"ssa": unit.id, "output": unit.output, "source": unit.source, "via": list(unit.via)}
    return {"kind": error.kind, "interfering": error.interfering, "first_level": in_levels[0] if in_levels else None, "a": side(error.a), "b": side(error.b)}


@dataclass
class FunctionMetrics:
    """Merge-quality metrics of one function at every level, plus coverage and the error pairs."""

    levels: List[LevelMetrics]
    errors: List[ErrorPair]  # FP/FN pairs over the union of all levels
    units: int
    named_units: int  # units with any source name
    conflicts: Dict[str, List[str]]  # unit id -> differing labels/outputs seen on its occurrences
    lost: List[str]  # DWARF variables of the function that are the source of no unit
    interference_available: bool


def compute_function_metrics(
    units: List[Unit],
    levels: Iterable[Level],
    interference: Set[FrozenSet[str]] | None,
    dwarf_variables: Iterable[str] = (),
    conflicts: Dict[str, List[str]] | None = None,
) -> FunctionMetrics:
    """Every level's metrics; the error pairs come from the union of all levels."""
    levels = list(levels)
    per_level = [level_metrics(units, level, interference)[0] for level in levels]
    _, errors = level_metrics(units, Level("union", frozenset().union(*(level.mechanisms for level in levels))), interference)
    seen_sources = {unit.source for unit in units if unit.source is not None}
    return FunctionMetrics(
        levels=per_level,
        errors=errors,
        units=len(units),
        named_units=sum(1 for unit in units if unit.source is not None),
        conflicts=dict(conflicts or {}),
        lost=sorted(set(dwarf_variables) - seen_sources),
        interference_available=interference is not None,
    )


def total_metrics(functions: Iterable[FunctionMetrics], levels: Iterable[Level]) -> List[LevelMetrics]:
    """Per level: the counts summed over all functions."""
    total = [LevelMetrics(level=level.name) for level in levels]
    for function in functions:
        for summed, metrics in zip(total, function.levels):
            summed.add(metrics)
    return total


def _mechanisms(level: Level) -> List[str]:
    return sorted(level.mechanisms)


def function_metrics_to_dict(metrics: FunctionMetrics, levels: Iterable[Level]) -> Dict[str, Any]:
    levels = list(levels)
    return {
        "levels": [level_data.to_dict() | {"mechanisms": _mechanisms(level)} for level_data, level in zip(metrics.levels, levels)],
        "coverage": {
            "units": metrics.units,
            "named_units": metrics.named_units,
            "conflicts": metrics.conflicts,
            "lost_dwarf_variables": metrics.lost,
        },
        "interference_available": metrics.interference_available,
        "fp_pairs": [error_to_dict(error, levels) for error in metrics.errors if error.kind == "FP"],
        "fn_pairs": [error_to_dict(error, levels) for error in metrics.errors if error.kind == "FN"],
    }


def total_metrics_to_dict(total: List[LevelMetrics], functions: Iterable[FunctionMetrics], levels: Iterable[Level]) -> Dict[str, Any]:
    functions = list(functions)
    return {
        "functions": len(functions),
        "levels": [level_data.to_dict() | {"mechanisms": _mechanisms(level)} for level_data, level in zip(total, levels)],
        "lost_dwarf_variables": sum(len(function.lost) for function in functions),
    }


def parse_levels(mechanisms: str | None) -> List[Level]:
    """The default levels, plus a "custom" level when ``--mechanisms a,b,...`` is given."""
    levels = list(DEFAULT_LEVELS)
    if mechanisms:
        levels.append(Level("custom", frozenset(name.strip() for name in mechanisms.split(",") if name.strip())))
    return levels


# --------------------------------------------------------------------------------------------- #
# Variable matching (classify each dewolf Variable's source, then collect matches across the CFG)
# --------------------------------------------------------------------------------------------- #


def collect_matches(graph: ControlFlowGraph) -> List[VariableMatch]:
    """Collect the distinct VariableMatch records across the CFG, sorted by (output name, lifted).

    Deduping by the whole record (not by name/SSA identity alone) keeps only genuine duplicates:
      * repeated occurrences of the same SSA variable produce identical records and collapse to one;
      * anything that differs stays separate - a different SSA variable merged into the same output
        name, and (crucially) the same identity carrying a different source.
    Keeping every distinct source matters: if we saved only one source per (name, SSA variable), the
    over-/under-merge analyses - which look at the set of sources per name and names per source -
    could miss a collision.
    """
    matches: Set[VariableMatch] = set()  # frozen VariableMatch is hashable;
    for instruction in graph.instructions:
        for variable in _variables_of(instruction):
            matches.add(_match(variable))
    return sorted(matches, key=lambda match: (match.variable, match.lifted or ""))


def _variables_of(instruction: Instruction) -> Iterator[Variable]:
    """Yield every Variable occurrence (definitions then requirements) of an instruction."""
    for variable in instruction.definitions + instruction.requirements:
        if isinstance(variable, Variable):
            yield variable


def _match(variable: Variable) -> VariableMatch:
    """Build the VariableMatch record for a single variable occurrence."""
    source, kind = classify_source(variable)
    return VariableMatch(variable=str(variable), lifted=_lifted_id(variable), source=source, kind=kind)


def _lifted_id(variable: Variable) -> str | None:
    """The "name#label" identifier of the SSA variable this occurrence replaced, if any."""
    lifted = variable.ssa_name
    return f"{lifted.name}#{lifted.ssa_label}" if lifted is not None else None


def collect_units(graph: ControlFlowGraph) -> Tuple[List[Unit], Dict[str, List[str]]]:
    """One Unit per SSA variable (the ssa_name of its occurrences), plus the units whose occurrences disagree.

    Different source names: unlabeled, reported as conflict. Same name, different chains: the most certain chain.
    """
    outputs: DefaultDict[str, Set[str]] = defaultdict(set)
    labels: DefaultDict[str, Set[Tuple[str, Tuple[str, ...]]]] = defaultdict(set)
    for instruction in graph.instructions:
        for variable in _variables_of(instruction):
            if isinstance(variable, GlobalVariable) or variable.ssa_name is None:
                continue
            unit_id = _lifted_id(variable)
            outputs[unit_id].add(variable.name)
            origin = variable.provenance
            if origin is not None and origin.source_name is not None:
                labels[unit_id].add((origin.source_name, tuple(origin.name_via)))
    level_rank = {level.name: index for index, level in enumerate(DEFAULT_LEVELS)}
    units: List[Unit] = []
    conflicts: Dict[str, List[str]] = {}
    for unit_id in sorted(outputs):
        names = sorted(outputs[unit_id])
        sources = {source for source, _ in labels[unit_id]}
        source, via = None, ()
        if len(sources) == 1:
            source = next(iter(sources))
            via = min((chain for _, chain in labels[unit_id]), key=lambda chain: (level_rank.get(first_level(chain), len(level_rank)), chain))
        elif len(sources) > 1:
            conflicts[unit_id] = sorted(f"{name}[{format_chain(chain)}]" for name, chain in labels[unit_id])
        if len(names) > 1:
            conflicts[unit_id] = conflicts.get(unit_id, []) + [f"output names: {', '.join(names)}"]
        units.append(Unit(id=unit_id, output=names[0], source=source, via=via))
    return units, conflicts


def interference_pairs(graph: ControlFlowGraph) -> Set[FrozenSet[str]]:
    """The interfering SSA-variable pairs ({"name#label", "name#label"}) of an SSA CFG, computed with
    dewolf's own InterferenceGraph (the one out-of-SSA uses). Must be called right before out-of-SSA."""
    graph_interference = InterferenceGraph(graph)
    return {frozenset((f"{a.name}#{a.ssa_label}", f"{b.name}#{b.ssa_label}")) for a, b in graph_interference.edges}


def classify_source(variable: Variable) -> Tuple[str | None, MatchKind]:
    """Return the (source, kind) this out-of-SSA variable was matched to. Pure, no IO."""
    # After out-of-SSA the renamed variable carries its lifted provenance directly
    # (each renamed variable keeps the provenance of the SSA variable it replaces), so the C source name is
    # readable straight off the renamed variable.
    if variable.provenance is not None and variable.provenance.source_name is not None:
        # A global's DWARF name is matched by address; keep it a distinct kind so it does not enter
        # the over-/under-merge analysis (globals are not renamed/coalesced like local SSA variables).
        kind = MatchKind.DWARF_GLOBAL if isinstance(variable, GlobalVariable) else MatchKind.DWARF_LOCAL
        return variable.provenance.source_name, kind
    if isinstance(variable, GlobalVariable) and variable.is_constant:
        return _const_string(variable), MatchKind.CONST_STRING
    return None, MatchKind.UNMATCHED


def _const_string(global_var: GlobalVariable) -> str:
    """Render a read-only global's constant value as a readable string.

    String literals are stored as a Constant whose value is a list of single characters, so
    join them back into one string; otherwise stringify as is.
    """
    initial = global_var.initial_value
    value = initial.value if isinstance(initial, Constant) else initial
    if isinstance(value, List):
        return "".join(str(character) for character in value)
    return str(value)


# --------------------------------------------------------------------------------------------- #
# Code & edge extraction (recover the CFG's text and structure into the domain model)
# --------------------------------------------------------------------------------------------- #


def extract_code(graph: ControlFlowGraph, describe: Callable[[Variable], List[str]]) -> List[CodeBlock]:
    """Render a CFG as basic blocks of annotated instruction lines.

    ``describe(variable)`` returns the annotation tags for a single variable occurrence, so the
    same rendering serves different snapshots: DWARF source names right after lifting, SSA origins
    after out-of-SSA.
    """
    return [
        CodeBlock(
            address=block.address,
            lines=[CodeLine(text=str(instruction), annotations=_annotate(instruction, describe)) for instruction in block.instructions],
        )
        for block in sorted(graph.nodes, key=lambda block: block.address)
    ]


def _annotate(instruction: Instruction, describe: Callable[[Variable], List[str]]) -> Dict[str, List[str]]:
    """Collect describe(...) tags for every variable occurrence, keyed by variable name."""
    mapping: DefaultDict[str, Set[str]] = defaultdict(set)
    for variable in _variables_of(instruction):
        mapping[str(variable)].update(describe(variable))
    return {name: sorted(tags) for name, tags in mapping.items() if tags}


def ssa_origin(variable: Variable) -> List[str]:
    """The SSA name ("name#label") this variable stood for, if known (post-out-of-SSA annotation)."""
    ssa = variable.ssa_name
    return [f"{ssa.name}#{ssa.ssa_label}"] if ssa is not None else []


def source_name(variable: Variable) -> List[str]:
    """The matched DWARF source name of this variable, if any (post-preprocessing annotation)."""
    origin = variable.provenance
    return [origin.source_name] if origin is not None and origin.source_name is not None else []


def extract_edges(graph: ControlFlowGraph) -> List[CfgEdge]:
    """Render the CFG edges (post-out-of-SSA), so the basic-block graph structure is recoverable."""
    return [
        CfgEdge(
            source=edge.source.address,
            sink=edge.sink.address,
            condition=edge.condition_type.value,
            cases=[str(case) for case in edge.cases] if isinstance(edge, SwitchCase) else None,
        )
        for edge in sorted(graph.edges, key=lambda edge: (edge.source.address, edge.sink.address))
    ]


# --------------------------------------------------------------------------------------------- #
# Report assembly (combine variable matches, code snapshots, and edges into a FunctionReport)
# --------------------------------------------------------------------------------------------- #


def build_function_report(
    name: str, result: DecompilationResult, levels: Iterable[Level] = DEFAULT_LEVELS, dwarf_variables: Iterable[str] = ()
) -> FunctionReport:
    """Assemble the matches, code snapshots, edges, and merge-quality metrics into a FunctionReport."""
    graph = result.task.graph  # post-out-of-SSA CFG
    units, conflicts = collect_units(graph)
    return FunctionReport(
        name=name,
        matches=collect_matches(graph),
        code_preprocessed=result.code_preprocessed,
        code=extract_code(graph, describe=ssa_origin),
        edges=extract_edges(graph),
        metrics=compute_function_metrics(units, levels, result.interference, dwarf_variables, conflicts),
    )


# --------------------------------------------------------------------------------------------- #
# Infrastructure (dewolf pipeline)
# --------------------------------------------------------------------------------------------- #


@dataclass
class DecompilationResult:
    """A decompiled function: the finished task plus the post-preprocessing code snapshot.

    The snapshot is taken after the preprocessing stages (which harmonize and propagate the DWARF
    source names - Coherence, register-pair handling, mem-phi conversion, missing definitions) but
    before the CFG/out-of-SSA stages mutate the graph further. Inspecting the source names here
    checks that lifting plus preprocessing propagate them correctly, before renaming muddies things.
    """

    task: DecompilerTask
    code_preprocessed: List[CodeBlock]
    # interfering SSA-variable pairs right before out-of-SSA (None if it could not be computed)
    interference: Set[FrozenSet[str]] | None = None


class OutOfSsaDecompiler:
    """Runs the dewolf pipeline up to and including out-of-SSA translation for a function.

    The pipeline is split at the preprocessing boundary so the CFG can be snapshot in between:
    preprocessing runs, the source-name-annotated code is captured, then the CFG stages and
    out-of-SSA run; right before out-of-SSA the interference graph is captured (achievable recall).
    Several DecompilerPipeline.run calls are equivalent to one combined run - run()
    early-returns on task.failed, and no CFG/out-of-SSA stage depends on a preprocessing stage
    (the only declared dependency, bitfield-comparison-unrolling -> expression-propagation, is
    within the post-preprocessing phase), so each pipeline validates on its own.
    """

    _frontend: BinaryninjaFrontend
    _options: Options
    _preprocessing: DecompilerPipeline
    _cfg_stages: DecompilerPipeline
    _out_of_ssa: DecompilerPipeline

    def __init__(self, frontend: BinaryninjaFrontend, options: Options) -> None:
        """Store the frontend/options and build the preprocessing and post-preprocessing pipelines."""
        self._frontend = frontend
        self._options = options
        self._preprocessing, self._cfg_stages, self._out_of_ssa = self._build_pipelines(options)

    def run(self, name: str) -> DecompilationResult:
        """Lift, run preprocessing, snapshot the source-name-annotated code, then run the rest."""
        task = DecompilerTask(name, name, self._options)
        self._frontend.lift(task)
        self._preprocessing.run(task)
        code_preprocessed = extract_code(task.graph, describe=source_name)
        self._cfg_stages.run(task)
        interference = None
        if not task.failed:
            try:
                interference = interference_pairs(task.graph)
            except Exception as exc:  # evaluation only: fall back to raw recall
                logging.warning(f"{name}: interference graph failed ({type(exc).__name__}: {exc}); achievable recall = raw recall")
        self._out_of_ssa.run(task)
        return DecompilationResult(task=task, code_preprocessed=code_preprocessed, interference=interference)

    @staticmethod
    def _build_pipelines(options: Options) -> Tuple[DecompilerPipeline, DecompilerPipeline, DecompilerPipeline]:
        """Build the (preprocessing, CFG stages, out-of-SSA) pipelines.

        decompile.py does NOT run the full default.CFG_STAGES list: it selects CFG stages BY NAME
        from the ``pipeline.cfg_stages`` option (via DecompilerPipeline.from_strings), which omits
        graph-expression-folding / dead-component-pruner / edge-pruner and uses a different
        order/multiplicity. We mirror that exact selection and order so the CFG fed into out-of-SSA
        is identical, then stop after OutOfSsaTranslation (skipping the restructuring and AST
        stages, which run after out-of-SSA and do not affect it).
        """
        name_to_stage = {stage.name: stage for stage in CFG_STAGES}
        post_stages = [name_to_stage[name] for name in options.getlist("pipeline.cfg_stages") if name in name_to_stage]
        return DecompilerPipeline(PREPROCESSING_STAGES.copy()), DecompilerPipeline(post_stages), DecompilerPipeline([OutOfSsaTranslation])



# --------------------------------------------------------------------------------------------- #
# Presentation (text + JSON; depend only on the domain model)
# --------------------------------------------------------------------------------------------- #


class TextReportRenderer:
    """Prints a FunctionReport as human-readable text."""

    _KIND_ORDER = (MatchKind.DWARF_LOCAL, MatchKind.DWARF_GLOBAL, MatchKind.CONST_STRING, MatchKind.UNMATCHED)

    def render(self, report: FunctionReport) -> None:
        """Print the report's variable matching, tallies, and collisions.

        The code snapshots and CFG edges are intentionally not printed - they are large and go to
        the JSON only; use inspect_report.py to view them (or any other field) from the JSON.
        """
        print(f"\n## {report.name}")
        self._render_initial_matching(report.initial_matching())
        self._render_matches(report.matches)
        print("  ### SSA-variable matching (per lifted SSA variable)")
        self._render_tally(report.tally_by_kind())
        print("  ### output-variable matching (per out-of-SSA name; matched if any SSA variable matched)")
        self._render_tally(report.tally_by_output_name())
        self._render_collisions("over-merged variables (one name -> multiple source variables)", report.overmerged())
        self._render_collisions("under-merged variables (one source variable -> multiple names)", report.undermerged())
        self._render_collisions("conflicts (one SSA variable -> multiple source variables)", report.conflicts())
        if report.metrics is not None:
            self.render_metrics(report.metrics)

    @staticmethod
    def _fmt(value: float | None) -> str:
        return f"{value:6.3f}" if value is not None else f"{'-':>6}"

    def _render_metric_table(self, rows: List[LevelMetrics], indent: str = "    ") -> None:
        print(f"{indent}{'level':15} {'labeled':>9} {'P':>6} {'R':>6} {'R_ach':>6} {'F1':>6} {'F1_ach':>6}   TP/FP/FN (FN interfering)")
        for row in rows:
            ratio = f"{row.labeled}/{row.units}"
            values = " ".join(self._fmt(value) for value in (row.precision, row.recall, row.recall_achievable, row.f1, row.f1_achievable))
            print(f"{indent}{row.level:15} {ratio:>9} {values}   {row.tp}/{row.fp}/{row.fn} ({row.fn_interfering})")

    def render_metrics(self, metrics: FunctionMetrics) -> None:
        """Print the per-level metric table, coverage, and the FP/FN pairs."""
        interference = "" if metrics.interference_available else "; interference UNAVAILABLE, R_ach = R"
        print(f"  ### merge quality (pairs of labeled SSA variables; {metrics.units} units, {metrics.named_units} named{interference})")
        self._render_metric_table(metrics.levels)
        if metrics.conflicts:
            print(f"    unit conflicts: " + "; ".join(f"{unit}: {', '.join(values)}" for unit, values in metrics.conflicts.items()))
        if metrics.lost:
            print(f"    DWARF variables on no unit (lost): {', '.join(metrics.lost)}")
        if metrics.errors:
            print("    errors (level = first level at which the pair counts):")
            for error in sorted(metrics.errors, key=lambda error: (error.kind, error.a.source or "", error.a.output, error.a.id, error.b.id)):
                print(f"      {self._format_error(error)}")

    @staticmethod
    def _format_error(error: ErrorPair) -> str:
        level = first_level(error.a.via + error.b.via)
        side = lambda unit: f"{unit.id}->{unit.output} {unit.source}[{format_chain(unit.via)}]"
        flag = "  (interfering)" if error.interfering else ""
        return f"{error.kind} [{level}] {side(error.a)}  vs  {side(error.b)}{flag}"

    def render_total(self, total: List[LevelMetrics], functions: int) -> None:
        """Print the table summed over all functions."""
        print(f"\n## TOTAL over {functions} analyzed function(s) (summed pair counts)")
        self._render_metric_table(total, indent="  ")

    @staticmethod
    def render_written(output_path: str) -> None:
        """Print the confirmation that the JSON output was written."""
        print(f"\nwrote {output_path}")

    @staticmethod
    def render_skipped(name: str, message: str) -> None:
        """Print the header and skip note for a function that was not analyzed."""
        print(f"\n## {name}")
        print(f"  (skipped: {message})")

    @staticmethod
    def _render_initial_matching(matching: Dict[str, List[str]]) -> None:
        """Print the DWARF source name matched to each variable right after preprocessing."""
        if not matching:
            return
        print("  ### initial dwarf matching (post-preprocessing)")
        for variable, sources in matching.items():
            print(f"  {variable:14} - source variable: {', '.join(sources)}")

    @staticmethod
    def _render_matches(matches: List[VariableMatch]) -> None:
        """Print one line per match: output name, lifted SSA variable, matched source, and kind."""
        print("  ### variable matching")
        for match in matches:
            lifted = match.lifted or "-"
            source = match.source or "(none)"
            print(f"  {match.variable:14} - lifted {lifted:14} - source variable: {source}  [{match.kind.value}]")

    def _render_tally(self, tally: Dict[MatchKind, KindTally]) -> None:
        """Print the matched/total counts per kind, in the canonical kind order."""
        for kind in self._KIND_ORDER:
            if kind in tally:
                print(f"  {kind.value:13} {tally[kind].matched}/{tally[kind].total}")

    @staticmethod
    def _render_collisions(title: str, collisions: Dict[str, List[str]]) -> None:
        """Print a collision table (over-/under-merges), or nothing when there are none."""
        if not collisions:
            return
        print(f"  ### {title}")
        for group, values in collisions.items():
            print(f"    {group} -> {', '.join(values)}")


class NullReportRenderer:
    """Renderer that prints nothing; selected with --quiet for large evaluations."""

    def render(self, report: FunctionReport) -> None:
        pass

    def render_skipped(self, name: str, message: str) -> None:
        pass

    def render_written(self, output_path: str) -> None:
        pass

    def render_total(self, total: List[LevelMetrics], functions: int) -> None:
        pass


class JsonReportSerializer:
    """Serializes a FunctionReport to a JSON-ready dict."""

    def __init__(self, levels: Iterable[Level] = DEFAULT_LEVELS) -> None:
        self._levels = list(levels)

    def function_to_dict(self, report: FunctionReport) -> Dict[str, Any]:
        """Convert a FunctionReport into a JSON-serializable dict of all its fields and analyses."""
        return {
            "matched": report.matched,
            "total": report.total,
            "by_kind": self._tally_to_dict(report.tally_by_kind()),
            "by_output_name": self._tally_to_dict(report.tally_by_output_name()),
            "overmerged": report.overmerged(),
            "undermerged": report.undermerged(),
            "conflicts": report.conflicts(),
            "initial_matching": report.initial_matching(),
            "variables": [self._match_to_dict(match) for match in report.matches],
            "code_preprocessed": [self._block_to_dict(block) for block in report.code_preprocessed],
            "code": [self._block_to_dict(block) for block in report.code],
            "edges": [self._edge_to_dict(edge) for edge in report.edges],
            "metrics": function_metrics_to_dict(report.metrics, self._levels) if report.metrics is not None else None,
        }

    @staticmethod
    def _tally_to_dict(tally: Dict[MatchKind, KindTally]) -> Dict[str, Any]:
        """Serialize the per-kind matched/total tally, keyed by kind value."""
        return {kind.value: {"matched": item.matched, "total": item.total} for kind, item in tally.items()}

    @staticmethod
    def _match_to_dict(match: VariableMatch) -> Dict[str, Any]:
        """Serialize a single VariableMatch record."""
        return {"variable": match.variable, "lifted": match.lifted, "source": match.source, "kind": match.kind.value}

    @staticmethod
    def _block_to_dict(block: CodeBlock) -> Dict[str, Any]:
        """Serialize a code block: its address and its annotated instruction lines."""
        return {
            "block": block.address,
            "instructions": [{"text": line.text, "annotations": line.annotations} for line in block.lines],
        }

    @staticmethod
    def _edge_to_dict(edge: CfgEdge) -> Dict[str, Any]:
        """Serialize a CFG edge, including switch cases only when present."""
        data: Dict[str, Any] = {"source": edge.source, "sink": edge.sink, "condition": edge.condition}
        if edge.cases is not None:
            data["cases"] = edge.cases
        return data


# --------------------------------------------------------------------------------------------- #
# CLI orchestration
# --------------------------------------------------------------------------------------------- #


def default_output_path(binary: str) -> str:
    """Derive the output file from the binary name so distinct binaries do not overwrite each other.

    Uses the full basename (not the stem) so variants such as ``test.O2`` / ``test.stripped`` keep
    separate reports.
    """
    return f"variable_matching_{Path(binary).name}.json"


def parse_args(argv: List[str] | None = None) -> argparse.Namespace:
    """Parse the command-line arguments (binary, optional function list, optional output path)."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("binary", help="path to the -g compiled binary")
    parser.add_argument("functions", nargs="?", default=None, help="comma-separated function names (default: all)")
    parser.add_argument("output", nargs="?", default=None, help="output JSON path (default: variable_matching_<binary-name>.json)")
    parser.add_argument("-q", "--quiet", action="store_true", help="suppress all terminal output (still writes the JSON)")
    parser.add_argument("--ssa-algo", dest="ssa_algo", default="min", help="SSA elimination algorithm (default: variable renaming)")
    parser.add_argument(
        "--mechanisms",
        default=None,
        help="extra 'custom' certainty level: comma-separated name_via mechanisms that count "
        "(dwarf, propagation, cse, coherence, copy, identity), e.g. dwarf,cse",
    )
    return parser.parse_args(argv)


def _dwarf_variables(binary: str) -> Dict[str, List[str]]:
    """{function: [DWARF local/parameter names]}; empty if unavailable."""
    try:
        from decompiler.frontend.binaryninja.dwarf import DwarfVariableResolver

        functions = DwarfVariableResolver.for_path(binary)._functions
        return {name: [variable.name for variable in function.variables] for name, function in functions.items()}
    except Exception as exc:  # evaluation only: report without the lost-variable list
        logging.warning(f"DWARF inventory unavailable ({type(exc).__name__}: {exc}); lost variables are not reported")
        return {}


def main(argv: List[str] | None = None) -> None:
    """Run the report for each requested function and write the combined JSON output.

    Decompiles each function up to out-of-SSA, printing a skip note for functions whose pipeline
    failed or raised, and rendering plus serializing a FunctionReport for the rest.
    """
    args = parse_args(argv)
    # Silence pipeline logging (e.g. DeadLoopElimination "could not convert ... into z3 logic"),
    logging.getLogger().setLevel(logging.ERROR)
    function_list = {name.strip() for name in args.functions.split(",")} if args.functions else None
    output_path = args.output or default_output_path(args.binary)

    options = Options.load_default_options()
    options.update({"out-of-ssa-translation.mode": args.ssa_algo})
    frontend = BinaryninjaFrontend.from_path(args.binary, options)
    decompiler = OutOfSsaDecompiler(frontend, options)
    renderer = NullReportRenderer() if args.quiet else TextReportRenderer()
    levels = parse_levels(args.mechanisms)
    serializer = JsonReportSerializer(levels)
    dwarf_variables = _dwarf_variables(args.binary)
    all_metrics: List[FunctionMetrics] = []

    functions: Dict[str, Dict[str, Any]] = {}
    for name in frontend.get_all_function_names():
        if function_list is not None and name not in function_list:
            continue
        try:
            result = decompiler.run(name)
        except Exception as exc:
            message = f"decompiling {name} raised {type(exc).__name__}: {exc}"
            renderer.render_skipped(name, message)
            functions[name] = {"status": "decompilation-error", "message": message, "report": None}
            continue

        if result.task.failed:
            message = f"decompiling {name} failed at stage {result.task.failure_origin}"
            renderer.render_skipped(name, message)
            functions[name] = {"status": "failed", "message": message, "report": None}
            continue

        try:
            report: FunctionReport = build_function_report(name, result, levels, dwarf_variables.get(name, ()))
            serialized_report = serializer.function_to_dict(report)
        except Exception as exc:
            message = f"building the report for {name} failed after a successful decompilation: {type(exc).__name__}: {exc}"
            renderer.render_skipped(name, message)
            functions[name] = {"status": "parsing-error", "message": message, "report": None}
            continue

        renderer.render(report)  # I/O: pipe/print errors propagate, not miscategorized as a function error
        functions[name] = {"status": "success", "message": None, "report": serialized_report}
        if report.metrics is not None:
            all_metrics.append(report.metrics)

    total = total_metrics(all_metrics, levels)
    renderer.render_total(total, len(all_metrics))
    metrics = total_metrics_to_dict(total, all_metrics, levels)
    output = {"binary": args.binary, "functions": functions, "metrics": metrics}
    Path(output_path).write_text(json.dumps(output, indent=2))
    renderer.render_written(output_path)


if __name__ == "__main__":
    main()

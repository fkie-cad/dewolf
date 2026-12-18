"""Module for the value based interference graph of the Boissinot et al. Out of SSA."""

from __future__ import annotations

from typing import Dict, Iterable, Iterator, List, Optional, Tuple, Union

from decompiler.structures.graphs.basicblock import BasicBlock
from decompiler.structures.graphs.cfg import ControlFlowGraph
from decompiler.structures.interferencegraph import InterferenceGraph, ParallelCopy, can_be_in_same_class
from decompiler.structures.pseudo.expressions import Variable
from decompiler.structures.pseudo.instructions import Assignment, Instruction
from networkx import topological_sort


class ValueInterferenceGraph(InterferenceGraph):
    """
    Interference graph where variables with the same value do not interfere.

    Two variables are not connected by an edge if one is a copy of the other and they can be in the same class
    (see can_be_in_same_class), despite possible live range interference.

    Boissinot builds it with only_same_class (see InterferenceGraph). This needs that Boissinot only compares classes whose variables can
    all be in the same class: it merges two classes only if can_be_in_same_class holds, and the variables of a Phi-function are copies
    of its destination after the translation to conventional SSA, as are the variables of a Relation.
    """

    def __init__(
        self,
        cfg: ControlFlowGraph = None,  # type: ignore
        function_parameters: Optional[List[Variable]] = None,
        only_same_class: bool = False,
        parallel_copies: Optional[List[List[Assignment]]] = None,
    ):
        """
        Initialize the Interference Graph given a control flow graph. Inserts edges between all variables interfering by our definition of
        interference (see function can_be_in_same_class).

        :param cfg: The control flow graph whose interference graph we want to construct.
        :param function_parameters: The function parameters, whose entry copies (label 0) are defined at function entry.
        :param only_same_class: If set, only the interferences between variables that can be in the same class are added.
        :param parallel_copies: The parallel copies whose assignments are in the CFG, one after the other. Each parallel copy is one step,
            as in the paper (all sources are read before any destination is written), so the order of its assignments does not matter.
        """
        self._value_classes: Dict[Variable, Variable] = dict()
        self._parallel_copy_of: Dict[int, int] = {
            id(assignment): index for index, assignments in enumerate(parallel_copies or []) for assignment in assignments
        }
        self._build_variable_classes(cfg, function_parameters or [])
        super().__init__(cfg, function_parameters, only_same_class)

    def have_same_value(self, variable_1: Variable, variable_2: Variable) -> bool:
        """Returns True if the two variables have the same value (V(a) = V(b) in the paper)."""
        return self._value_classes.get(variable_1, variable_1) == self._value_classes.get(variable_2, variable_2)

    def liveness_steps(self, instructions: List[Instruction]) -> List[Union[Instruction, ParallelCopy]]:
        """Returns the instructions in program order, where the consecutive assignments of one parallel copy are merged into one step."""
        steps: List[Union[Instruction, ParallelCopy]] = []
        previous_index: Optional[int] = None
        for instruction in instructions:
            index = self._parallel_copy_of.get(id(instruction))
            if index is None:
                steps.append(instruction)
            elif index == previous_index:
                steps[-1].requirements.extend(instruction.requirements)  # type: ignore
                steps[-1].definitions.extend(instruction.definitions)  # type: ignore
            else:
                steps.append(ParallelCopy(list(instruction.requirements), list(instruction.definitions)))
            previous_index = index
        return steps

    def _is_copy_assignment(self, instruction: Instruction) -> bool:
        """Returns True if the instruction is an assignment between two variables."""
        return (
            isinstance(instruction, Assignment)
            and isinstance(instruction.value, Variable)
            and isinstance(instruction.destination, Variable)
        )

    def _collect_variables(self, cfg: ControlFlowGraph) -> Iterator[Variable]:
        """Yields all variables present in the given control flow graph."""
        for instruction in cfg.instructions:
            for subexpression in instruction.subexpressions():
                if isinstance(subexpression, Variable):
                    yield subexpression

    def _build_variable_classes(self, cfg: ControlFlowGraph, function_parameters: List[Variable]) -> None:
        """
        Build a value class for every variable.

        If there is a copy assignment, the variables have the same value at that point and therefore do not interfere, despite possible
        live range interference. For two variables to be in the same value class, can_be_in_same_class has to return True.
        The entry copy (label 0) of each function parameter, used or not, is defined at function entry and has its own value.
        """
        for variable in self._collect_variables(cfg):
            self._value_classes[variable] = variable
        for parameter in function_parameters:
            entry_copy = parameter.copy(ssa_label=0)
            self._value_classes.setdefault(entry_copy, entry_copy)

        basic_block: BasicBlock
        for basic_block in topological_sort(cfg.dominator_tree._graph):  # type: ignore
            for instruction in basic_block:
                if self._is_copy_assignment(instruction) and can_be_in_same_class(instruction.value, instruction.destination):
                    self._value_classes[instruction.destination] = self._value_classes[instruction.value]  # type: ignore

    def _add_interference_edges(self, pairs: Iterable[Tuple[Variable, Variable]]) -> None:
        """Adds the given pairs of interfering variables as edges, except the pairs of variables of the same value class."""
        value_classes = self._value_classes
        self.add_edges_from((first, second) for first, second in pairs if value_classes[first] != value_classes[second])

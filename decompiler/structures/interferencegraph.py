"""Class for the Interference Graph"""

from __future__ import annotations

from itertools import combinations
from typing import Iterable, List, Optional, Set, Tuple

from decompiler.pipeline.commons.livenessanalysis import LivenessAnalysis
from decompiler.structures.graphs.cfg import BasicBlock, ControlFlowGraph
from decompiler.structures.pseudo.expressions import Variable
from decompiler.structures.pseudo.instructions import Assignment, Instruction, Phi
from decompiler.util.insertion_ordered_set import InsertionOrderedSet
from networkx import Graph


class InterferenceGraph(Graph):
    def __init__(self, cfg: ControlFlowGraph = None, function_parameters: Optional[List[Variable]] = None):
        """
        Initialize the Interference Graph given a control flow graph.

        :param cfg: The control flow graph whose interference graph we want to construct.
        :param function_parameters: The function parameters, whose entry copies (label 0) are live at function entry.
        """
        super().__init__()
        if not cfg:
            cfg = ControlFlowGraph()
        self._construct_interference_graph(cfg, function_parameters)

    def are_interfering(self, *variables: Variable) -> bool:
        """Checks whether the given variables interfere."""
        return any(self.has_edge(variable_1, variable_2) for variable_1, variable_2 in combinations(variables, 2))

    def classes_interfere(self, first_class: Iterable[Variable], second_class: Iterable[Variable]) -> bool:
        """Checks whether a variable of the first class interferes with a variable of the second class.
        We check the neighbors of the smaller class against the other class."""
        first_class, second_class = set(first_class), set(second_class)
        if len(first_class) > len(second_class):
            first_class, second_class = second_class, first_class
        return any(neighbor in second_class for variable in first_class if variable in self for neighbor in self.neighbors(variable))

    def get_interfering_variables(self, *variables: Variable) -> Iterable[Tuple[Variable, Variable]]:
        """Returns all variable pairs that interfere in the given set of variables"""
        for variable_1, variable_2 in combinations(variables, 2):
            if self.has_edge(variable_1, variable_2):
                yield variable_1, variable_2

    def get_subgraph_of(self, variable_group: InsertionOrderedSet[Variable]) -> InterferenceGraph:
        """
        Computes the Interference graph that only has the vertices in 'variable_group' as vertices

        :param variable_group: The vertices whose subgraph we want to compute.
        :return: Returns the subgraph of the interference graph that contains exactly the variables (vertices) that are contained in the
        set 'variable_group'.
        """
        subgraph = InterferenceGraph()
        subgraph.add_nodes_from((node for node in variable_group if node in self.nodes))
        for node1, node2 in combinations(subgraph.nodes, 2):
            if self.are_interfering(node1, node2):
                subgraph.add_edge(node1, node2)
        return subgraph

    def contract_independent_set(self, variables: List[Variable]) -> None:
        """
        Contract the given set of variables if they are an independent set to a node with the given name. Otherwise, we raise an error.

        :param variables: Set of variables we want to contract.
        """
        remaining_variable = variables[0]
        for variable in variables[1:]:
            if self.has_edge(variable, remaining_variable):
                raise ValueError(f"The given set of variables is not an independent set. At least two variables interfere!")
            self.add_edges_from((remaining_variable, neighbor) for neighbor in self.neighbors(variable))
            self.remove_node(variable)

    def update_for_instruction_sequence(
        self, instructions: List[Instruction], live_after: InsertionOrderedSet[Variable]
    ) -> InsertionOrderedSet[Variable]:
        """
        Adds the interferences of a sequence of instructions without branches, given the set of variables that is live after the sequence.

        :param instructions: The instructions whose interferences we add, in program order.
        :param live_after: The set of variables that is live after the last instruction (it is not modified).
        :return: The set of variables that is live before the first instruction.

        A copy of the same value does not interfere with it (x = v; y = v: x and v are equal while both are live).
        """
        current_live_set = InsertionOrderedSet(live_after)
        self._create_interference(current_live_set)
        for index in reversed(range(len(instructions))):
            current_live_set = self._update_interference_graph_live_set_regarding(
                instructions[index], current_live_set, _copies_of_value_read_at(instructions, index)
            )
        return current_live_set

    def _construct_interference_graph(self, cfg: ControlFlowGraph, function_parameters: Optional[List[Variable]] = None) -> None:
        """
        Constructs the interference graph of a given control flow graph.

        :param cfg: The control flow graph whose interference graph we want to compute
        :param function_parameters: The function parameters, whose entry copies (label 0) are live at function entry.
        """
        liveness_analysis = LivenessAnalysis(cfg)
        self._create_interference(liveness_analysis.live_out_of(None))
        if function_parameters:
            self._add_function_parameter_interference(liveness_analysis, cfg.root, function_parameters)
        for basicblock in cfg:
            self._create_interference(liveness_analysis.live_out_of(basicblock))
            current_live_set = liveness_analysis.live_out_of(basicblock)
            non_phi_instructions = [i for i in basicblock.instructions if not isinstance(i, Phi)]
            for instruction in reversed(non_phi_instructions):
                current_live_set = self._update_interference_graph_live_set_regarding(instruction, current_live_set)
            # The variables of current_live_set pairwise interfere. LiveIn is contained in it, so its variables pairwise interfere as well.
            # To be safe, we add the interferences of the live-in variables that are not in it.
            if missing_live_in := liveness_analysis.live_in_of(basicblock) - current_live_set:
                self._interference_graph_add_edges(missing_live_in, current_live_set)

            dead_phi_function_definitions = liveness_analysis.defs_phi_of(basicblock) - liveness_analysis.live_in_of(basicblock)
            self._interference_graph_add_edges(dead_phi_function_definitions, liveness_analysis.live_in_of(basicblock))

    def _add_function_parameter_interference(
        self, liveness_analysis: LivenessAnalysis, root: BasicBlock, function_parameters: List[Variable]
    ) -> None:
        """
        Add the entry copies (label 0) of all function parameters, used or not. They are live at function entry, so they interfere with each
        other and with every variable live at function entry, i.e., the Phi-arguments from the entry and the live-in of the root.

        A used entry copy is never defined, so it is live at entry; we take it from there to keep its type and aliasing.
        """
        live_at_entry = liveness_analysis.live_out_of(None) | (liveness_analysis.live_in_of(root) - liveness_analysis.defs_phi_of(root))
        used_entry_copies = {variable.name: variable for variable in live_at_entry if variable.ssa_label == 0}
        entry_copies = InsertionOrderedSet(
            used_entry_copies.get(parameter.name, parameter.copy(ssa_label=0)) for parameter in function_parameters
        )
        self._create_interference(entry_copies)
        self.add_edges_from((entry_copy, variable) for entry_copy in entry_copies for variable in live_at_entry if entry_copy != variable)

    def _create_interference(self, variables: InsertionOrderedSet[Variable]) -> None:
        """
        Adds an edge between every pair of variables in the set 'variables' to the interference graph.

        :param variables: A set of variables that pairwise interfere with each other.
        """
        for var in variables:
            self.add_node(var)

        for first_variable, second_variable in combinations(variables, 2):
            self.add_edge(first_variable, second_variable)

    def _interference_graph_add_edges(self, new_variables: Set[Variable], current_variables: InsertionOrderedSet[Variable]) -> None:
        """
        Adds an edge between every variable in 'new_variables' and 'current_variables' to the interference graph,
        i.e., for each var_1 in new_variables and each var_2 in current_variables we add the edge (var_1, var_2) to the interference graph.
        Furthermore, for each pair of variables in `new_variables` we add an edge to the interference graph.

        :param new_variables: The set of variables that we add to the set of live variables.
        :param current_variables: The set of variables that were live.
        """
        for new_var in new_variables:
            self.add_node(new_var)
            for current_var in current_variables:
                self.add_edge(new_var, current_var)

        for new_var, current_var in combinations(new_variables, 2):
            self.add_edge(new_var, current_var)

    def _update_interference_graph_live_set_regarding(
        self, instruction: Instruction, current_live_set: InsertionOrderedSet[Variable], same_value: Set[Variable] = frozenset()
    ) -> InsertionOrderedSet[Variable]:
        """
        This functions computes the set of variables that is live before instruction 'instruction' and adds an edge between all these
        variables.
        More precisely, we compute the set of variables (new_variables) that are live before the instruction but not after the instruction,
        and the set of variables that is no longer live before the instruction (removed_variables cap current_live_set). We have to be
        careful with variables that are not used and contained in 'removed_variables'. These are only live at this certain point.

        :param instruction: The instruction we consider.
        :param current_live_set: the set of variables that is live after instruction 'instruction'
        :param same_value: Live variables that hold the value the instruction reads, so they do not interfere with the read variables.
        :return: The set of variables that are live before instruction 'instruction'
        """
        new_variables = InsertionOrderedSet(instruction.requirements) - current_live_set
        removed_variables = InsertionOrderedSet(instruction.definitions)
        if unused_variables := removed_variables - current_live_set:
            self._interference_graph_add_edges(unused_variables, current_live_set)
        current_live_set -= removed_variables
        if new_variables:
            self._interference_graph_add_edges(new_variables, current_live_set - same_value)
        current_live_set.update(new_variables)
        return current_live_set


def _copies_of_value_read_at(instructions: List[Instruction], index: int) -> Set[Variable]:
    """
    Returns the destinations of the copies 'x = v' before instructions[index] that still hold the value of v, if instructions[index] is a
    copy 'y = v', i.e., v is not redefined between 'x = v' and 'y = v'.
    """
    instruction = instructions[index]
    if not isinstance(instruction, Assignment) or not isinstance(value := instruction.value, Variable):
        return set()
    same_value = set()
    for earlier in instructions[:index]:
        if value in earlier.definitions:
            same_value.clear()
        if isinstance(earlier, Assignment) and earlier.value == value:
            same_value.add(earlier.destination)
    return same_value

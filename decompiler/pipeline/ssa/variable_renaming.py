"""Module for renaming variables in Out of SSA."""

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from operator import attrgetter
from typing import Container, DefaultDict, Dict, Iterable, Iterator, List, Optional, Set, Tuple, Union

from decompiler.pipeline.ssa.conditional_attribute_helper import PhiPairs
from decompiler.pipeline.ssa.conditional_weights import ConditionalWeights
from decompiler.pipeline.ssa.dependency_graph import dependency_graph_from_cfg
from decompiler.pipeline.ssa.variable_classes import VariableClassSplitter
from decompiler.structures.graphs.cfg import ControlFlowGraph
from decompiler.structures.interferencegraph import InterferenceGraph
from decompiler.structures.pseudo.expressions import GlobalVariable, Variable
from decompiler.structures.pseudo.instructions import BaseAssignment, Instruction, Relation
from decompiler.structures.pseudo.typing import Type
from decompiler.task import DecompilerTask
from decompiler.util.insertion_ordered_set import InsertionOrderedSet
from decompiler.util.lexicographical_bfs import LexicographicalBFS
from networkx import Graph, connected_components


@dataclass
class LabelCounter:
    """Class that count how often a label occurs."""

    occurrences: DefaultDict[int, int] = field(default_factory=lambda: defaultdict(int))

    def occurrence_of_class(self, class_label: int) -> int:
        """Returns the occurrence of the given class"""
        return self.occurrences[class_label]

    def increase_occurrence_of_class(self, class_label: int) -> None:
        """increases the occurrence of the given class"""
        self.occurrences[class_label] += 1

    def get_most_occurring_class_from(self, possible_classes: Set[int]) -> Optional[int]:
        """Returns the class most occurring class under the given set of classes."""
        occurrence = 0
        chosen_color = None
        for color in possible_classes:
            if color in self.occurrences and self.occurrence_of_class(color) > occurrence:
                occurrence = self.occurrence_of_class(color)
                chosen_color = color
        return chosen_color


@dataclass
class ClassDistribution:
    """Class that keeps track of how a given variable name is distributed among the classes."""

    distribution_of: DefaultDict[str, LabelCounter] = field(default_factory=lambda: defaultdict(LabelCounter))

    def increase_occurrence_of(self, variable: str, class_label: int) -> None:
        """Increases the number of occurrences of variables with the name `variable` in class `class_label` by one."""
        self.distribution_of[variable].increase_occurrence_of_class(class_label)


@dataclass
class VariableClassesHandler:
    """
    A helper dataclass to correctly update the variable classes
    """

    variable_class: DefaultDict[int, Set[Variable]]
    color_class_of: Dict[Variable, int] = field(default_factory=dict)
    class_distribution: ClassDistribution = field(default_factory=ClassDistribution)

    def add_variable_to_class(self, variable: Variable, var_class: int):
        """Adds the given variable to the given dataclass and updates all helpers."""
        self.color_class_of[variable] = var_class
        self.variable_class[var_class].add(variable)
        self.class_distribution.increase_occurrence_of(variable.name, var_class)

    def clean_up_helpers(self):
        """Empties the helper variables."""
        self.color_class_of = dict()
        self.class_distribution = ClassDistribution()

    def get_distribution_of(self, variable: str) -> LabelCounter:
        """
        Returns for the given variable-name its distribution among the different classes.

        These information are saved in an object of type LabelCounter.
        """
        return self.class_distribution.distribution_of[variable]


class VariableRenamer:
    """Base class for variable renaming"""

    new_variable_name = "var_"

    def __init__(self, task: DecompilerTask, interference_graph: InterferenceGraph):
        self.cfg = task.graph
        self.interference_graph = interference_graph

        self.variable_for_function_arg: Dict[str, Variable] = self._get_function_argument_variables(task.function_parameters)
        self._variables_contracted_to: Dict[Variable, List[Variable]] = {var: [var] for var in self.interference_graph}
        self._contract_variables_that_need_same_name()

        self.renaming_map: Dict[Variable, Variable] = dict()
        self.check_variable_name()

    def check_variable_name(self):
        """Checks whether the chosen variable name is valid."""
        if self.new_variable_name in self.variable_for_function_arg:
            error_message = (
                f"We need to think of a different name than {self.new_variable_name} for the replacement variable, "
                f"because an function argument has the same name."
            )
            logging.error(error_message)
            raise NameError(error_message)

    def rename(self):
        """
        This function replaces in each instruction a variable by the variable in replacement_for_variable[variable].
        """
        for instruction in self.cfg.instructions:
            for variable in instruction.requirements + instruction.definitions:
                self._replace_variable_in_instruction(variable, instruction)

        self._remove_redundant_assignments()

    def _replace_variable_in_instruction(self, variable: Variable, instruction: Instruction) -> None:
        """Replace the given variable in the given instruction"""
        if variable not in self.renaming_map:
            return
        replacement_variable = self.renaming_map[variable].copy()
        # carry the lifted variable's provenance (incl. matched DWARF source_name) onto the renamed
        # variable, so the C source variable is readable directly from renamed_var.provenance. A renamed
        # variable merges a whole SSA renaming class; each occurrence keeps the provenance of the
        # specific SSA variable it replaced (so conflicting merges stay visible). Independent of
        # ssa_name, so set outside the ssa_label guard (also covers the Relation.rename path below).
        replacement_variable.provenance = variable.provenance
        if variable.ssa_label is not None:
            replacement_variable.ssa_name = variable.copy()
        instruction.substitute(variable, replacement_variable)
        if isinstance(instruction, Relation):
            instruction.rename(variable, replacement_variable)

    def _remove_redundant_assignments(self):
        """
        This function remove Assignments of the form 'var_1 = var_1' which occur because we rename some variables.
        """
        for basic_block in self.cfg.nodes:
            new_instructions = list()
            for instruction in basic_block.instructions:
                if not isinstance(instruction, BaseAssignment):
                    new_instructions.append(instruction)
                elif instruction.destination != instruction.value:
                    if isinstance(instruction, Relation):
                        raise ValueError(f"In Relation {instruction} not all variables have the same name after renaming!")
                    new_instructions.append(instruction)
            basic_block.instructions = new_instructions

    def _get_function_argument_variables(self, function_parameters: List[Variable]) -> Dict[str, Variable]:
        """
        This function returns for each function argument its entry copy, i.e., the variable in the interference graph with the same name
        and SSA-label 0. The interference graph contains these copies and makes them interfere with each other.

        :return: A dictionary that maps each function argument to its entry copy.
        """
        parameter_names = {parameter.name for parameter in function_parameters}
        return {
            variable.name: variable
            for variable in self.interference_graph.nodes
            if variable.name in parameter_names and variable.ssa_label == 0
        }

    def _contract_variables_that_need_same_name(self) -> None:
        """
        Initialize the dictionary that maps to each variable the set of variable that must have the same name.

        We do this for
        -> Relations
        """
        dependency_graph = self.create_same_name_dependency_graph()

        for connected_component in connected_components(dependency_graph):
            connected_component = sorted(connected_component, key=attrgetter("ssa_label"))
            self.interference_graph.contract_independent_set(connected_component)
            self._variables_contracted_to[connected_component[0]] = connected_component

    def create_same_name_dependency_graph(self):
        """Returns a graph that adds an edge between two variables if they should get the same name."""
        graph = Graph()
        for relation in [instruction for instruction in self.cfg.instructions if isinstance(instruction, Relation)]:
            graph.add_edge(relation.destination, relation.value)
        return graph

    def compute_new_name_for_each_variable(self):
        """
        This function computes the new variable name for each color class.
        """
        counter: int = 0
        type_of_global = self._type_of_each_global(
            variable for variable_class in self._variable_classes_handler.variable_class.values() for variable in variable_class
        )
        reserved_names = set(self.variable_for_function_arg) | set(type_of_global)
        for variable_class in self._variable_classes_handler.variable_class.values():
            if self._global_name_of(variable_class) is None:
                new_variable, counter = self._new_variable_name_for(variable_class, counter, reserved_names)
            for variable in variable_class:
                if isinstance(variable, GlobalVariable):
                    # do not rename global variables - retain their symbols where present.
                    self.renaming_map[variable] = self.renamed_copy(variable, variable.name, type_of_global[variable.name])
                else:
                    self.renaming_map[variable] = self.renamed_copy(variable, new_variable.name, new_variable.type)

    def rename_classes(self, variable_classes: List[List[Variable]]) -> None:
        """
        Give all variables of a class the same new name and the type of the class: the name of its global variable or function argument
        if it contains one, otherwise the name var_i, numbered in the order of the classes, as in compute_new_name_for_each_variable.

        The names of the global variables and function arguments are reserved, so no other class gets them.
        """
        reserved_names = set(self.variable_for_function_arg)
        reserved_names.update(
            variable.name for variable_class in variable_classes for variable in variable_class if isinstance(variable, GlobalVariable)
        )
        counter = 0
        for variable_class in variable_classes:
            if (global_name := self._global_name_of(variable_class)) is not None:
                new_name = global_name
            else:
                new_variable, counter = self._new_variable_name_for(variable_class, counter, reserved_names)
                new_name = new_variable.name
            class_type = self.class_type(variable_class)
            for variable in variable_class:
                self.renaming_map[variable] = self.renamed_copy(variable, new_name, class_type)

    @classmethod
    def _type_of_each_global(cls, variables: Iterable[Variable]) -> Dict[str, Type]:
        """Return for each global name one type: all its variables are one memory location, so they are one variable of the decompiled code."""
        globals_of_name: DefaultDict[str, List[Variable]] = defaultdict(list)
        for variable in variables:
            if isinstance(variable, GlobalVariable):
                globals_of_name[variable.name].append(variable)
        return {name: cls.class_type(variables) for name, variables in globals_of_name.items()}

    @staticmethod
    def split_classes_by_type(variable_classes: Iterable[List[Variable]]) -> List[List[Variable]]:
        """
        Split each class of non-aliased variables with different types by type. The classes that are not split come first.

        A variable of the decompiled code has one type. A class of aliased variables is not split: its variables are one memory location,
        so they keep one name even if their types differ; they get one type (see class_type).
        """
        unsplit_classes = []
        split_classes = []
        for variable_class in variable_classes:
            types = InsertionOrderedSet(variable.type for variable in variable_class)
            if len(types) <= 1 or all(variable.is_aliased for variable in variable_class):
                unsplit_classes.append(variable_class)
            else:
                for variable_type in types:
                    split_classes.append([variable for variable in variable_class if variable.type == variable_type])
        return unsplit_classes + split_classes

    @staticmethod
    def class_type(variable_class: Iterable[Variable]) -> Type:
        """Return the one type of all variables of the class, the type of its variable with the lowest SSA-label."""
        return min(variable_class, key=attrgetter("ssa_label", "name")).type

    @staticmethod
    def renamed_copy(variable: Variable, name: str, vartype: Type) -> Variable:
        """
        Return the variable renamed to the given name and type, without SSA-label. It keeps its own kind (e.g., global), tags and
        provenance, so the information where the renamed variable comes from is not lost.
        """
        renamed_variable = variable.copy(name=name, vartype=vartype, ssa_name=variable)
        renamed_variable.ssa_label = None  # copy keeps the SSA-label if None is given
        return renamed_variable

    @staticmethod
    def _global_name_of(variable_class: List[Variable]) -> Optional[str]:
        """Return the name of the global variable of the class, or None. A class contains either one global variable or none."""
        global_names = {variable.name for variable in variable_class if isinstance(variable, GlobalVariable)}
        if not global_names:
            return None
        if len(global_names) > 1 or not all(isinstance(variable, GlobalVariable) for variable in variable_class):
            raise ValueError(f"The variable class {variable_class} contains several global variables or global and other variables.")
        return global_names.pop()

    def _function_argument_in(self, variable_class: Iterable[Variable]) -> Optional[Variable]:
        """Return the function argument (its entry copy) in the given class, or None. Two arguments interfere, so a class has at most one."""
        argument_set = set(self.variable_for_function_arg.values()).intersection(variable_class)
        if len(argument_set) > 1:
            error_message = f"All input arguments should interfere, but the arguments in {argument_set} are in the same color class."
            logging.error(error_message)
            raise ValueError(error_message)
        return argument_set.pop() if argument_set else None

    @classmethod
    def numbered_name(cls, counter: int, reserved_names: Container[str] = ()) -> Tuple[str, int]:
        """Return the name var_<counter>, or with the next counter whose name is not reserved, and the counter for the next name."""
        while (name := f"{cls.new_variable_name}{counter}") in reserved_names:
            counter += 1
        return name, counter + 1

    def _new_variable_name_for(
        self, variable_class: Iterable[Variable], counter: int, reserved_names: Container[str] = ()
    ) -> Tuple[Variable, int]:
        """
        This function computes the new variable name for the class (set) of input variables

        :param variable_class: The color class whose new name we want to compute.
        :param counter: The counter for the variable name.
        :param reserved_names: The names a class without function argument may not get, e.g., the names of the global variables.
        :return: The new variable name.
        """
        if (argument := self._function_argument_in(variable_class)) is not None:
            new_variable = Variable(argument.name, self.class_type(variable_class))
        else:
            variable, *_ = variable_class
            name, counter = self.numbered_name(counter, reserved_names)
            new_variable = Variable(name, self.class_type(variable_class), is_aliased=variable.is_aliased)

        return new_variable, counter


class SimpleVariableRenamer(VariableRenamer):
    """
    A simple renaming strategy, that renames each SSA-Variable by the non SSA-variable whose name consists of the variable name
    together with the SSA-label, i.e., the SSA-variable v#3 is replaced by the non SSA-variable v_3.
    """

    def __init__(self, task: DecompilerTask, interference_graph: InterferenceGraph):
        super().__init__(task, interference_graph)
        self._generate_renaming_map()

    def _generate_renaming_map(self):
        """
        This function simply renames a SSA-variable to a non SSA-variable by adding the label to the name.
        Global variables keep their name and get one type per name. The renamed variables keep their kind, tags and provenance.
        """
        type_of_global = self._type_of_each_global(
            v for variable in self.interference_graph.nodes for v in self._variables_contracted_to[variable]
        )
        for variable in self.interference_graph.nodes:
            for v in self._variables_contracted_to[variable]:
                if isinstance(v, GlobalVariable):
                    self.renaming_map[v] = self.renamed_copy(v, v.name, type_of_global[v.name])
                else:
                    self.renaming_map[v] = self.renamed_copy(v, f"{variable.name}_{variable.ssa_label}", variable.type)

        for argument, variable in self.variable_for_function_arg.items():
            for v in self._variables_contracted_to[variable]:  # variables joined to the argument by Relations get its name too
                self.renaming_map[v] = self.renamed_copy(v, argument, variable.type)


class MinimalVariableRenamer(VariableRenamer):
    """
    A minimal renaming strategy, that renames the SSA-variables such that the total number of non SSA-variables is (almost) minimal.
    Therefore, we construct color-classes by using lexicographical BFS on the interference graph. When the interference graph is chordal
    this leads to a minimum number of possible variables.
    """

    def __init__(self, task, interference_graph: InterferenceGraph):
        """
        self._color_classes is a dictionary where the set of keys is the set of colors
        and to each color we assign the set of variables of this color.
        """
        super().__init__(task, interference_graph)
        self._variable_classes_handler: VariableClassesHandler = VariableClassesHandler(defaultdict(set))
        self._generate_renaming_map()

    def _generate_renaming_map(self):
        """
        We want to find a minimal number of variables for the replacement:
            - Compute the class of variables that can have the same name using lexicographical BFS

        :return: A dictionary that assigns each SSA-variable its new, non SSA-variable.
        """
        self._compute_color_classes()
        self.compute_new_name_for_each_variable()

    def _compute_color_classes(self):
        """
        This function computes a coloring for the interference graph, i.e., a collection of variable sets (color classes) that are pairwise
        disjoint and whose union is the set of all variables, s.t. each color class is an independent set in the interference graph.

         - It is optimal if the interference graph is chordal.
         - Otherwise it is a simple greedy algorithm.
         - We only color two variables with the same color, if they have the same type.
        """
        for variables in self._groupable_variables():
            self._add_color_classes_for(variables)

    def _groupable_variables(self) -> Iterator[InsertionOrderedSet[Variable]]:
        """
        This groups the variables in the interference graph according to their capability of getting the same name.
        More precisely, we have one group for each global name, each name of aliased variables and each type of the other variables,
        as in can_be_in_same_class: globals and other variables are never mixed.

        :return: A list of sets, that contain variables that can have the same name, if they do not interfere.
        """
        variables_of_type: DefaultDict[Union[Type, Tuple[str, str]], InsertionOrderedSet[Variable]] = defaultdict(InsertionOrderedSet)
        for variable in self.interference_graph.nodes():
            if isinstance(variable, GlobalVariable):
                variables_of_type[("global", variable.name)].add(variable)
            elif variable.is_aliased:
                variables_of_type[("aliased", variable.name)].add(variable)
            else:
                variables_of_type[variable.type].add(variable)
        yield from variables_of_type.values()

    def _add_color_classes_for(self, variables: InsertionOrderedSet[Variable]):
        """
        Compute a coloring for the variables in `variables` and add it to the color classes dictionary.
        """
        interference_subgraph = self.interference_graph.get_subgraph_of(variables)
        lex_bfs = LexicographicalBFS(interference_subgraph)

        self._variable_classes_handler.clean_up_helpers()
        for variable in lex_bfs.reverse_lexicographic_bfs():
            variable_color = self._get_optimal_color_for(variable, interference_subgraph)
            for var in self._variables_contracted_to[variable]:
                self._variable_classes_handler.add_variable_to_class(var, variable_color)

    def _get_optimal_color_for(self, variable: Variable, interference_subgraph: InterferenceGraph) -> int:
        """We compute the optimal color for the given variable."""
        possible_colors = set(self._get_possible_colors(interference_subgraph.neighbors(variable)))
        amount_usage_color: LabelCounter = self._variable_classes_handler.get_distribution_of(variable.name)
        chosen_color = amount_usage_color.get_most_occurring_class_from(possible_colors)
        return min(possible_colors) if chosen_color is None else chosen_color

    def _get_possible_colors(self, neighborhood: Iterable[Variable]) -> Set[int]:
        """Returns the set of possible colors for a variable that has the given set of variables as neighbours."""
        interfering_classes = set(self._classes_of(neighborhood))
        for color in self._variable_classes_handler.color_class_of.values():
            if color not in interfering_classes:
                yield color
        yield len(self._variable_classes_handler.variable_class)

    def _classes_of(self, neighborhood: Iterable[Variable]) -> Iterable[Variable]:
        """Returns the classes of the given set of variables"""
        for neighbor in neighborhood:
            if neighbor in self._variable_classes_handler.color_class_of:
                yield self._variable_classes_handler.color_class_of[neighbor]


class ConditionalVariableRenamer(VariableRenamer):
    """
    A renaming strategy that renames the SSA-variables, such that only variables that have a relation with each other can get the same name.
    Therefore, we construct a dependency-graph with weights, telling us how likely these two variables are the same variable, i.e.,
    copy-assignments are more likely to be identically than complicated computations.
    """

    def __init__(self, task: DecompilerTask, interference_graph: InterferenceGraph, phi_pairs: PhiPairs):
        """
        :param task: The decompiler task whose variables we want to rename.
        :param interference_graph: The interference graph of the control flow graph of the task.
        :param phi_pairs: The ordered pairs of variables that co-occurred in a phi function, see get_phi_pairs.
        """
        super().__init__(task, interference_graph)  # contracts the variables connected by Relations into one node
        # The linear model that scores variable pairs, the strategy of create_variable_classes and min_kept_score.
        self.weights = ConditionalWeights.from_file(task.options.getstring("out-of-ssa-translation.conditional_weights", fallback=""))
        self.phi_pairs = phi_pairs
        self.task = task
        self._generate_renaming_map(task.graph)

    def _generate_renaming_map(self, cfg: ControlFlowGraph) -> None:
        """
        Generate the renaming map for SSA variables.

        This function constructs a dependency graph from the given CFG, whose nodes are the contracted variables,
        creates variable classes, and computes new names for each variable. The process ensures that
        only variables with specific relationships can share the same name, as determined by the
        dependency graph.

        :param cfg: The control flow graph from which the dependency graph is derived.
        """
        # Only the representatives remain in the contracted interference graph, the other variables keep a stale entry of their own.
        node_contracted_to = {
            variable: representative
            for representative, members in self._variables_contracted_to.items()
            if representative in self.interference_graph
            for variable in members
        }
        dependency_graph = dependency_graph_from_cfg(cfg, self.weights, self.phi_pairs, node_contracted_to)
        dependency_graph = VariableClassSplitter(self.interference_graph, self.weights.strategy).split(dependency_graph)
        self.rename_classes(self._extract_classes(dependency_graph))

    def _extract_classes(self, dependency_graph: Graph) -> List[List[Variable]]:
        """Return the variable classes, i.e., the variables of each connected component of the dependency graph, split by type."""
        classes = []
        for component in connected_components(dependency_graph):
            variable_class = []
            for node in component:
                variable_class.extend(self._variables_contracted_to[node])
            classes.append(variable_class)
        return self.split_classes_by_type(classes)

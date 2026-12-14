"""Module for removing ELF stack canaries."""

import logging
from typing import Iterator

from decompiler.pipeline.preprocessing.util import match_expression
from decompiler.pipeline.stage import PipelineStage
from decompiler.structures.graphs.branches import BasicBlockEdgeCondition
from decompiler.structures.graphs.cfg import BasicBlock, UnconditionalEdge
from decompiler.structures.pseudo.instructions import Branch
from decompiler.structures.pseudo.operations import OperationType
from decompiler.task import DecompilerTask


class RemoveStackCanary(PipelineStage):
    """
    RemoveStackCanary finds and removes inlined stack canaries for ELF,
    based on _stack_chk_fail().
    Caution: this stage changes code semantic
    """

    name = "remove-stack-canary"
    STACK_FAIL_STR = "__stack_chk_fail"

    def run(self, task: DecompilerTask):
        if task.options.getboolean(f"{self.name}.remove_canary", fallback=False) and task.name != self.STACK_FAIL_STR:
            self._cfg = task.graph
            if len(self._cfg) == 1:
                return  # do not remove the only node
            for fail_node in list(self._contains_stack_check_fail()):
                if not self._can_patch(fail_node):
                    logging.warning(
                        f"{self.name}: unexpected control flow into {fail_node.name} in {task.name}, stack canary not removed there"
                    )
                    continue
                self._patch_canary(fail_node)

    def _contains_stack_check_fail(self) -> Iterator[BasicBlock]:
        """
        Iterate leaf nodes of cfg, yield nodes containing canary check.
        """
        leaf_nodes = [x for x in self._cfg.nodes if self._cfg.out_degree(x) == 0]
        for node in leaf_nodes:
            if self._is_stack_chk_fail(node):
                yield node

    def _is_stack_chk_fail(self, node: BasicBlock) -> bool:
        """
        Check if node contains call to __stack_chk_fail
        """
        return any(self.STACK_FAIL_STR in str(inst) for inst in node.instructions) or self._reached_by_failed_canary_check(node)

    def _reached_by_failed_canary_check(self, node: BasicBlock) -> bool:
        """
        Determine if the given `node` is reached by a failed stack canary check.

        This function checks if any incoming edges to the `node` are conditional branches
        that failed a stack canary check. It examines the predecessor nodes to see if the
        branching condition corresponds to a failed comparison involving the canary value.

        Args:
            node (BasicBlock): The basic block to check if it is reached by a failed canary check.

        Returns:
            bool: Returns `True` if the node is reached by a failed canary check; otherwise, `False`.

        The function specifically looks for conditions that match the pattern *(fsbase+0x28),
        indicating a check involving a stack canary. It then verifies if the condition's operation
        and the type of the edge align with typical patterns of failed canary checks:
        - `equal` operation with `false` edge condition, or
        - `not_equal` operation with `true` edge condition.
        """
        pattern = ("fsbase", 0x28)
        for in_edge in self._cfg.get_in_edges(node):
            predecessor = in_edge.source
            if len(predecessor.instructions) and isinstance(predecessor.instructions[-1], Branch):
                condition = predecessor.instructions[-1].condition
                if not (condition.operation, in_edge.condition_type) in {
                    (OperationType.equal, BasicBlockEdgeCondition.false),
                    (OperationType.not_equal, BasicBlockEdgeCondition.true),
                }:
                    continue
                if match_expression(predecessor, condition.left, pattern) or match_expression(predecessor, condition.right, pattern):
                    return True
        return False

    def _can_patch(self, node: BasicBlock) -> bool:
        """
        Check, before changing anything, that every path into the stack fail node can be patched:
        the same traversal as _patch_canary, without changes.
        """
        return all(self._can_remove_or_patch(pred) for pred in self._cfg.get_predecessors(node))

    def _can_remove_or_patch(self, node: BasicBlock) -> bool:
        if not node.is_empty() and not self._only_on_failed_canary_path(node):
            return self._ends_in_branch(node) or self._falls_through_into_fail_path(node)
        return all(self._can_remove_or_patch(pred) for pred in self._cfg.get_predecessors(node))

    def _patch_canary(self, node: BasicBlock):
        """
        Patch Branches to stack fail node.
        """
        for pred in self._cfg.get_predecessors(node):
            self._remove_empty_block_between(pred)
        self._cfg.remove_node(node)

    def _remove_empty_block_between(self, node: BasicBlock) -> None:
        """
        Removes empty nodes between stack fail and branch recursively.
        A non-empty node is removed as well if it is only reached by a failed canary check and only leads to stack fail.
        """
        if not node.is_empty() and not self._only_on_failed_canary_path(node):
            self._patch_branch_condition(node)
            return
        for pred in self._cfg.get_predecessors(node):
            self._remove_empty_block_between(pred)
        self._cfg.remove_node(node)

    def _only_on_failed_canary_path(self, node: BasicBlock) -> bool:
        """
        Check if node is reached by a failed canary check and has only one successor (towards stack fail),
        i.e., it is only executed on the fail path.
        """
        return self._cfg.out_degree(node) == 1 and self._reached_by_failed_canary_check(node)

    def _patch_branch_condition(self, node: BasicBlock) -> None:
        """
        If stack fail node is reached via direct Branch, remove Branch.
        If it is reached by falling through (see _falls_through_into_fail_path), keep the node: it becomes a leaf
        when the fail path is removed.
        """
        if self._ends_in_branch(node):
            node.instructions = node.instructions[:-1]
            for edge in self._cfg.get_out_edges(node):
                self._cfg.substitute_edge(edge, UnconditionalEdge(edge.source, edge.sink))
        elif not self._falls_through_into_fail_path(node):
            raise RuntimeError("did not expect to reach canary check this way")

    @staticmethod
    def _ends_in_branch(node: BasicBlock) -> bool:
        return isinstance(node.instructions[-1], Branch)

    def _falls_through_into_fail_path(self, node: BasicBlock) -> bool:
        """
        Check if node has no other successor than the fail path, e.g. a call to a non-returning function
        (exit, error(1, ...), a fatal helper) that the lifter did not recognize as such, so the compiler placed the
        __stack_chk_fail call right behind it. Every path through such a node ends the program (either in the callee
        or in __stack_chk_fail), so removing the edge to the fail path does not change any path that returns.
        """
        return self._cfg.out_degree(node) == 1

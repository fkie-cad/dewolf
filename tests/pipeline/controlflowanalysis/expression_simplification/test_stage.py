import pytest
from decompiler.pipeline.controlflowanalysis.expression_simplification.rules.collapse_constants import CollapseConstants
from decompiler.pipeline.controlflowanalysis.expression_simplification.rules.collapse_nested_constants import CollapseNestedConstants
from decompiler.pipeline.controlflowanalysis.expression_simplification.rules.rule import SimplificationRule
from decompiler.pipeline.controlflowanalysis.expression_simplification.rules.simplify_redundant_reference import SimplifyRedundantReference
from decompiler.pipeline.controlflowanalysis.expression_simplification.rules.simplify_trivial_arithmetic import SimplifyTrivialArithmetic
from decompiler.pipeline.controlflowanalysis.expression_simplification.rules.sub_to_add import SubToAdd
from decompiler.pipeline.controlflowanalysis.expression_simplification.rules.term_order import TermOrder
from decompiler.pipeline.controlflowanalysis.expression_simplification.stages import (
    ExpressionSimplificationAst,
    ExpressionSimplificationCfg,
    _ExpressionSimplificationBase,
)
from decompiler.structures.pseudo import (
    Assignment,
    BinaryOperation,
    Constant,
    Expression,
    Instruction,
    Integer,
    Operation,
    OperationType,
    UnaryOperation,
    Variable,
)


class _RedundantChanges(SimplificationRule):
    def apply(self, operation: Operation) -> list[tuple[Expression, Expression]]:
        return [(operation, operation)]


class _NoChanges(SimplificationRule):
    def apply(self, operation: Operation) -> list[tuple[Expression, Expression]]:
        return []


def _add(left: Expression, right: Expression) -> BinaryOperation:
    return BinaryOperation(OperationType.plus, [left, right])


def _sub(left: Expression, right: Expression) -> BinaryOperation:
    return BinaryOperation(OperationType.minus, [left, right])


def _c_i32(value: int) -> Constant:
    return Constant(value, Integer.int32_t())


def _v_i32(name: str, ssa_label: int = None) -> Variable:
    return Variable(name, Integer.int32_t(), ssa_label)


def _deref_address(variable: Variable) -> UnaryOperation:
    return UnaryOperation(OperationType.dereference, [UnaryOperation(OperationType.address, [variable])])


@pytest.mark.parametrize(
    ["rule_set", "instruction", "expected_result"],
    [
        ([TermOrder()], Assignment(_v_i32("a"), _add(_c_i32(1), _v_i32("b"))), Assignment(_v_i32("a"), _add(_v_i32("b"), _c_i32(1)))),
        ([CollapseConstants()], Assignment(_v_i32("a"), _sub(_c_i32(10), _add(_c_i32(3), _c_i32(2)))), Assignment(_v_i32("a"), _c_i32(5))),
        (
            [SubToAdd(), SimplifyTrivialArithmetic(), CollapseConstants(), CollapseNestedConstants()],
            Assignment(_v_i32("a"), _sub(_add(_v_i32("a"), _c_i32(5)), _c_i32(5))),
            Assignment(_v_i32("a"), _v_i32("a")),
        ),
    ],
)
def test_simplify_instructions_with_rule_set(rule_set: list[SimplificationRule], instruction: Instruction, expected_result: Instruction):
    _ExpressionSimplificationBase._simplify_instructions_with_rule_set([instruction], rule_set, 100, True)
    assert instruction == expected_result


@pytest.mark.parametrize(
    ["rule_set", "instruction", "max_iterations", "expect_exceed_max_iterations"],
    [
        ([_RedundantChanges()], Assignment(Variable("a"), BinaryOperation(OperationType.plus, [Constant(1), Variable("b")])), 10, True),
        ([_NoChanges()], Assignment(_v_i32("a"), _v_i32("b")), 0, False),
    ],
)
def test_simplify_instructions_with_rule_set_max_iterations(
    rule_set: list[SimplificationRule], instruction: Instruction, max_iterations: int, expect_exceed_max_iterations: bool
):
    iterations = _ExpressionSimplificationBase._simplify_instructions_with_rule_set([instruction], rule_set, max_iterations, True)
    assert (iterations > max_iterations) == expect_exceed_max_iterations


def test_cfg_simplification_keeps_dereferenced_address_as_destination():
    """*(&(v#2)) = x must not become v#2 = x in SSA form, because v#2 is already defined."""
    instruction = Assignment(_deref_address(_v_i32("v", 2)), _deref_address(_v_i32("w", 1)))
    ExpressionSimplificationCfg._simplify_instructions_with_rule_set([instruction], [SimplifyRedundantReference()], 100, True)
    assert instruction == Assignment(_deref_address(_v_i32("v", 2)), _v_i32("w", 1))


def test_ast_simplification_simplifies_dereferenced_address_as_destination():
    instruction = Assignment(_deref_address(_v_i32("v")), _deref_address(_v_i32("w")))
    ExpressionSimplificationAst._simplify_instructions_with_rule_set([instruction], [SimplifyRedundantReference()], 100, True)
    assert instruction == Assignment(_v_i32("v"), _v_i32("w"))

import pytest
from decompiler.pipeline.controlflowanalysis.expression_simplification.rules.simplify_redundant_reference import SimplifyRedundantReference
from decompiler.structures.pseudo import ArrayType, Expression, Integer, Operation, OperationType, UnaryOperation, Variable


@pytest.mark.parametrize(
    ["operation", "result"],
    [
        (UnaryOperation(OperationType.dereference, [UnaryOperation(OperationType.address, [var := Variable("x")])]), [var]),
        (UnaryOperation(OperationType.address, [Variable("x")]), []),
        (UnaryOperation(OperationType.dereference, [Variable("x")]), []),
        (
            UnaryOperation(
                OperationType.dereference, [UnaryOperation(OperationType.address, [Variable("arr", ArrayType(Integer.int32_t(), 16))])]
            ),
            [],
        ),
    ],
)
def test_simplify_redundant_reference(operation: Operation, result: list[Expression]):
    assert SimplifyRedundantReference().apply(operation) == [(operation, e) for e in result]

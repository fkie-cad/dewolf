from decompiler.pipeline.controlflowanalysis.expression_simplification.rules.rule import SimplificationRule
from decompiler.structures.pseudo import ArrayType, Expression, Operation, OperationType, UnaryOperation


class SimplifyRedundantReference(SimplificationRule):
    """
    Removes redundant nesting of referencing, immediately followed by referencing.

    `*(&(e0)) -> e0`

    Not applied if e0 is an array: `*(&arr)` accesses the first array element, not the whole array.
    """

    def apply(self, operation: Operation) -> list[tuple[Expression, Expression]]:
        match operation:
            case UnaryOperation(
                operation=OperationType.dereference, operand=UnaryOperation(operation=OperationType.address, operand=inner_operand)
            ) if not isinstance(inner_operand.type, ArrayType):
                return [(operation, inner_operand)]
            case _:
                return []

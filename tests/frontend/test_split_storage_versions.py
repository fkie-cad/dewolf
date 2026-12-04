"""A use of an SSA version that Binary Ninja only defines under another variable of the same storage refers to that definition.

BN numbers SSA versions per storage. After splitting rax into rax_15 and rax_16 (util-linux more get_line):
  rax_15#22 = __ctype_get_mb_cur_max()
  rax_16#63 = phi(rax_14#21, rax_16#22)
rax_16#22 has no definition, so phi-function-fixer failed. It is the value of rax_15#22.
"""

from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

from decompiler.frontend.binaryninja.handlers.variables import VariableHandler
from decompiler.structures.pseudo import Integer

REGISTER = SimpleNamespace(name="RegisterVariableSourceType")


@dataclass(eq=False)
class _BinjaVariable:
    name: str
    function: Any
    source_type: Any
    storage: int = 98
    type: Any = None


@dataclass(eq=False)
class _BinjaSsaVariable:
    var: _BinjaVariable
    version: int


def _mlil(definitions):
    """Binja mlil whose ssa form defines exactly the given ssa variables."""
    ssa_form = SimpleNamespace(
        ssa_vars=definitions,
        aliased_vars=[],
        get_ssa_var_definition=lambda v: SimpleNamespace(address=0x404AF9) if v in definitions else None,
        get_ssa_var_uses=lambda v: [],
    )
    return SimpleNamespace(ssa_form=ssa_form)


def _handler():
    lifter = MagicMock()
    lifter.lift.return_value = Integer.int64_t()
    return VariableHandler(lifter)


def test_use_of_version_defined_by_other_variable_of_same_storage():
    function = SimpleNamespace(start=0x404A00)
    rax_15_22 = _BinjaSsaVariable(_BinjaVariable("rax_15", function, REGISTER), 22)
    rax_16_22 = _BinjaSsaVariable(_BinjaVariable("rax_16", function, REGISTER), 22)
    function.mlil = _mlil([rax_15_22])

    variable = _handler().lift_variable_ssa(rax_16_22)

    assert (variable.name, variable.ssa_label) == ("rax_15", 22)


def test_defined_version_keeps_its_variable():
    function = SimpleNamespace(start=0x404A00)
    rax_16_23 = _BinjaSsaVariable(_BinjaVariable("rax_16", function, REGISTER), 23)
    function.mlil = _mlil([rax_16_23])

    variable = _handler().lift_variable_ssa(rax_16_23)

    assert (variable.name, variable.ssa_label) == ("rax_16", 23)

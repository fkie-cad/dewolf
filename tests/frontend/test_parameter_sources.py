"""Tests for the System V entry-parameter source (parameter_sources.py) and the eightbyte classification it uses."""

import shutil
import subprocess
from typing import Dict

import pytest
from decompiler.structures.pseudo import SourceVariable

# Entry registers from the System V calling convention (parameter_sources.sysv_entry_registers).
# --------------------------------------------------------------------------------------------- #


_EIGHTBYTES = {"integer": ("integer",), "sse": ("sse",), "memory": (), "other": None}


def _sysv(parameters, returns_in_memory=False):
    """Registers -> names for parameters given as (name, class name or tuple of eightbyte classes)."""
    from decompiler.frontend.binaryninja.dwarf import DwarfFunction
    from decompiler.frontend.binaryninja.parameter_sources import sysv_entry_registers

    function = DwarfFunction(
        0x1000,
        (),
        tuple(SourceVariable(name, offset) if name is not None else None for offset, (name, _) in enumerate(parameters, start=1)),
        "f",
        tuple(_EIGHTBYTES[kind] if isinstance(kind, str) else kind for _, kind in parameters),
        returns_in_memory,
    )
    return {register: source.name for register, source in sysv_entry_registers(function).items()}


def test_sysv_integer_and_sse_classes_are_counted_separately():
    assert _sysv([("a", "integer"), ("b", "sse"), ("c", "integer"), ("d", "sse")]) == {"rdi": "a", "xmm0": "b", "rsi": "c", "xmm1": "d"}


def test_sysv_hidden_result_pointer_shifts_integer_registers():
    assert _sysv([("a", "integer"), ("b", "integer")], returns_in_memory=True) == {"rsi": "a", "rdx": "b"}


def test_sysv_memory_parameters_consume_no_register():
    assert _sysv([("big", "memory"), ("a", "integer")]) == {"rdi": "a"}


def test_sysv_unknown_layout_stops_assignment():
    """A parameter whose layout could not be classified may take any registers: everything after it stays unnamed."""
    assert _sysv([("a", "integer"), ("s", "other"), ("b", "integer"), ("x", "sse")]) == {"rdi": "a"}


def test_sysv_unclassifiable_return_names_nothing():
    """Unknown whether rdi carries a hidden result pointer: no register is named."""
    assert _sysv([("a", "integer")], returns_in_memory=None) == {}


def test_sysv_small_aggregates_take_one_register_per_eightbyte():
    """Only the first eightbyte's register is named; the second one is consumed."""
    pair, mixed = ("integer", "integer"), ("sse", "integer")
    assert _sysv([("a", "integer"), ("p", pair), ("cmp", "integer")]) == {"rdi": "a", "rsi": "p", "rcx": "cmp"}
    assert _sysv([("m", mixed), ("k", "integer"), ("x", "sse")]) == {"xmm0": "m", "rsi": "k", "xmm1": "x"}


def test_sysv_aggregate_without_enough_registers_goes_to_the_stack():
    """A two-register struct with one register left is passed in memory; later parameters still get it."""
    five = [(f"p{index}", "integer") for index in range(5)]
    assert _sysv(five + [("s", ("integer", "integer")), ("g", "integer")])["r9"] == "g"


def test_sysv_unnamed_parameter_consumes_its_register():
    assert _sysv([(None, "integer"), ("b", "integer")]) == {"rsi": "b"}


def test_sysv_parameters_beyond_the_registers_are_on_the_stack():
    names = [(f"p{index}", "integer") for index in range(7)]
    table = _sysv(names)
    assert table["r9"] == "p5" and "p6" not in table.values()


# --------------------------------------------------------------------------------------------- #
# Entry registers from Binary Ninja's parameter variables (debug_view_parameters._entry_registers),
# with stubs for the Binary Ninja objects: a placement is a register name, or None for the stack.


def test_canonical_register_names():
    from decompiler.frontend.binaryninja.parameter_sources import canonical_register

    assert canonical_register(None, "zmm3") == "xmm3"
    assert canonical_register(None, "ymm0") == "xmm0"
    assert canonical_register(None, "rdi") == "rdi"


def _compile(tmp_path_factory, name: str, sources: Dict[str, str], flags) -> str:
    pytest.importorskip("elftools")
    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    directory = tmp_path_factory.mktemp(name)
    paths = []
    for file_name, text in sources.items():
        path = directory / file_name
        path.write_text(text)
        paths.append(str(path))
    out = directory / name
    result = subprocess.run(["gcc", *flags, "-o", str(out), *paths], capture_output=True)
    if result.returncode != 0 or not out.exists() or out.read_bytes()[:4] != b"\x7fELF":
        pytest.skip(f"could not build {name}: {result.stderr.decode()[:200]}")
    return str(out)


def _functions_by_name(path: str):
    from decompiler.frontend.binaryninja.dwarf import _parse_dwarf

    by_name: Dict[str, list] = {}
    for function in _parse_dwarf(path).values():
        by_name.setdefault(function.name, []).append(function)
    return by_name


_TYPES_SOURCE = """\
struct small { int a; int b; };
struct big { long a, b, c; };
int f(int a, double b, char *c, struct big s, long double ld, int d) { return a + (int)b + c[0] + (int)s.a + (int)ld + d; }
struct big g(int a) { struct big r = {a, a, a}; return r; }
int h(struct small s, int a) { return s.a + a; }
int main(void) { struct big s = {1, 2, 3}; struct small t = {1, 2}; char c = 0; return f(1, 2.0, &c, s, 3.0L, 4) + (int)g(5).a + h(t, 6); }
"""


def test_parameter_type_classes_and_sysv_registers(tmp_path_factory):
    from decompiler.frontend.binaryninja.parameter_sources import sysv_entry_registers


_AGGREGATES_SOURCE = """\
struct pair { long a, b; };
struct dpair { double x, y; };
struct mixed { double d; long l; };
struct small { int a; float f; };
struct card { int rank; int suit; };
struct withld { long double x; };
struct tiny { char c[3]; };
union number { int i; float f; };
struct packed { char c; int i; } __attribute__((packed));
struct empty { };
long bf(long a, long b, struct pair p, long (*cmp)(void)) { return a + b + p.a + p.b + cmp(); }
long ex(long a, long b, long c, long d, long e, struct pair p, long g) { return a + b + c + d + e + p.a + g; }
double mx(struct mixed m, int k, struct dpair q, struct small s) { return m.d + m.l + k + q.x + q.y + s.a + s.f; }
int cd(struct card a, const struct card *b, int n, struct tiny t) { return a.rank + b->suit + n + t.c[0]; }
long double ld(struct withld w, int k) { return w.x + k; }
int un(union number u, struct packed p, int k) { return u.i + p.i + k; }
struct dpair rd(int a) { struct dpair r = {a, a}; return r; }
int em(struct empty e, int a) { (void)e; return a; }
long call(void) { return 1; }
int main(void) {
    struct pair p = {1, 2}; struct mixed m = {1.0, 2}; struct dpair q = {1.0, 2.0}; struct small s = {1, 2.0f};
    struct card c = {1, 2}; struct withld w = {1.0L}; struct tiny t = {{1, 2, 3}}; union number u = {1}; struct packed k = {1, 2};
    struct empty e = {};
    return (int)(bf(1, 2, p, call) + ex(1, 2, 3, 4, 5, p, 7) + mx(m, 1, q, s) + cd(c, &c, 1, t) + ld(w, 1) + un(u, k, 1) + rd(1).x + em(e, 1));
}
"""


def test_aggregates_are_classified_like_gcc_passes_them(tmp_path_factory):
    """Register tables for structs passed by value, checked once against gcc -O0 prologues:
    bf: rdi, rsi, rdx+rcx (pair), r8; ex: pair on the stack, g in r9; mx: xmm0+rdi (mixed), esi,
    xmm1+xmm2 (dpair), rdx (small); cd: rdi (card), rsi, edx, rcx (tiny); ld: withld in memory, edi."""
    from decompiler.frontend.binaryninja.parameter_sources import sysv_entry_registers

    binary = _compile(tmp_path_factory, "aggregates", {"aggregates.c": _AGGREGATES_SOURCE}, ["-g", "-O0"])
    functions = {name: found[0] for name, found in _functions_by_name(binary).items()}
    names = lambda name: {register: source.name for register, source in sysv_entry_registers(functions[name]).items()}
    assert names("bf") == {"rdi": "a", "rsi": "b", "rdx": "p", "r8": "cmp"}
    assert names("ex") == {"rdi": "a", "rsi": "b", "rdx": "c", "rcx": "d", "r8": "e", "r9": "g"}
    assert names("mx") == {"xmm0": "m", "rsi": "k", "xmm1": "q", "rdx": "s"}
    assert names("cd") == {"rdi": "a", "rsi": "b", "rdx": "n", "rcx": "t"}
    assert names("ld") == {"rdi": "k"}
    assert names("un") == {"rdi": "u", "rsi": "k"}  # union {int, float}: INTEGER; packed struct: memory
    assert functions["rd"].returns_in_memory is False and names("rd") == {"rdi": "a"}  # dpair returned in xmm0/xmm1
    assert names("em") == {"rdi": "a"}  # an empty struct (GNU C, size 0) takes no register
    classes = {p.name: e for p, e in zip(functions["mx"].parameters, functions["mx"].eightbytes)}
    assert classes == {"m": ("sse", "integer"), "k": ("integer",), "q": ("sse", "sse"), "s": ("integer",)}


# --------------------------------------------------------------------------------------------- #
# Location expressions pyelftools cannot parse (unknown operations such as DW_OP_reinterpret).
# --------------------------------------------------------------------------------------------- #


def test_hidden_result_pointer_is_reported_for_aggregates_returned_in_memory():
    from decompiler.frontend.binaryninja.dwarf import DwarfFunction, DwarfVariableResolver
    from decompiler.frontend.binaryninja.parameter_sources import SysVAbiParameterSource

    resolver = DwarfVariableResolver(None)
    resolver.arch = "x64"
    resolver._functions = {0x1000: DwarfFunction(0x1000, (), (), "g", (), True), 0x2000: DwarfFunction(0x2000, (), (), "h", (), False)}
    source = SysVAbiParameterSource(resolver, None)
    assert (
        source.has_hidden_result_pointer(0x1000)
        and not source.has_hidden_result_pointer(0x2000)
        and not source.has_hidden_result_pointer(0x3000)
    )

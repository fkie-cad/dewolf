# DWARF source names in dewolf

dewolf attaches C source-variable names from DWARF to its variables and carries them through the pipeline.
Currently the names are metadata only: they do not influence any decision in the decompiler. 
They could also be used to improve the output, e.g. to name variables.
A name is only set when it is unambiguous: with conflicting candidates a variable gets no name, and
an existing name is never overwritten.

---

## 1. Where the names live

Each variable has a `provenance` (`VariableProvenance`). It is not part of the variable's identity
and not printed.

| Field                    | Meaning                                                                |
| ------------------------ | ---------------------------------------------------------------------- |
| `source_type`, `storage` | Binary Ninja storage (stack offset or register)                        |
| `value_address`          | first address at which the value is live (see below)                   |
| `function`               | function start address                                                 |
| `source_name`            | C source-variable name, or `None`                                      |
| `source_id`              | DWARF DIE offset of that variable (tells apart two `i`), or `None`     |
| `name_via`               | **how** the name was obtained (see below)                              |
| `dwarf_ambiguous`        | several DWARF variables match: no name, also not inferred later        |
| `dwarf_storage_names`    | all source variables DWARF ever places in this storage in the function |

`value_address`: The instruction after the defining one; 
for phis, mem-phis and parameters the block / function entry. 
Aliased versions use their memory definition (call, store, mem-phi). DWARF ranges are looked up here.

### `name_via`: the chain

The first element is the **root**, which is how the name first appeared. Every further element is
an **inheritance step**, in which the decompiler replaced a named variable by another one and the
replacement took over the name.

| Mechanism     | Kind      | Stage                                              |
| ------------- | --------- | -------------------------------------------------- |
| `dwarf`       | observed  | lifter (+ mem-phi conversion, missing definitions) |
| `coherence`   | inferred  | coherence (preprocessing)                          |
| `copy`        | inferred  | coherence (preprocessing)                          |
| `propagation` | inherited | expression propagation                             |
| `cse`         | inherited | common subexpression elimination                   |
| `identity`    | inherited | identity elimination                               |

Rules:
- `dwarf`: exactly one DWARF variable is in scope and in the storage at `value_address` and at every use
  (addresses without any match are ignored). Several → no name, and the version is marked `dwarf_ambiguous`.
  Parameters are also matched by position. Aliased versions that mem-phi conversion or missing definitions
  create get the lifter's lookup for their memory version.
- `coherence`: all named SSA versions of a Binary Ninja variable agree → the unnamed versions get the name;
  not if DWARF puts several source variables in the storage.
- `copy`: `a = b` with exactly one side named → the other side gets the name (one hop), only for pure
  temporaries (storage DWARF never uses, e.g. `rax` at -O0). The name means "holds the value of".
- `propagation`: `x = v` is propagated and x is gone → v gets x's name; compound values are remembered for CSE.
- `cse`: the new `cN` (or an existing variable) gets the name if the values it replaces have exactly one name.
- `identity`: the unnamed replacement of an identity group gets the name all named members agree on.

Examples: `("dwarf",)`, `("dwarf", "cse")`, `("coherence", "propagation")`.

Two names are the same only if `source_name` and `source_id` match. A variable whose candidates
disagree is a conflict: it gets no name, and no later stage names it either.

Not named: 
- a register pair (`loc_N`) unless both halves have the same name and chain; 
- `tmp_N` from the instruction length handler (created after out-of-SSA); 
- variables the edge pruner creates (not in the default pipeline).

---

## 2. Tools

### Turn DWARF off
- **Binary Ninja's own DWARF import** (affects BN's analysis): `python decompile.py BINARY --no-use-debug-info`
  (sets `analysis.debugInfo.internal`). In the GUI: Settings → `analysis.debugInfo.internal`.
- **dewolf's DWARF matching** reads DWARF itself with pyelftools, independently of Binary Ninja. It always runs
  when the binary has DWARF and cannot be turned off; the names are metadata only and do not change the output.

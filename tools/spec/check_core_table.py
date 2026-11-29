#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
"""Compare Table 12.3 of the requirements with the core model.

models/core/table.qnt names, for every input row and node state of the
model, the requirements its reaction implements (`TABLE`). This script
checks that:

  1. the rows of Table 12.3 and the rows of `TABLE` are the same inputs
     (by the mapping below), and the four states are the same;
  2. every cell of `TABLE` names exactly the requirements of its cell in
     Table 12.3; a cell of Table 12.3 that is "Drop" without a requirement
     is the empty set in `TABLE`;
  3. every input row that `react` in models/core/core.qnt dispatches on is a
     row of `TABLE`.

A cell the model abstracts names its reason in `ABSTRACT` of table.qnt
instead; such cells are listed, not compared.

Exit status 0 when every check passes, 1 otherwise.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
REQ = (ROOT / "docs" / "spec" / "requirements.md").read_text()
CORE = (ROOT / "models" / "core" / "core.qnt").read_text()
TABLE_QNT = (ROOT / "models" / "core" / "table.qnt").read_text()

STATES = {"No bus": "NoBus", "Not a member": "NotMember", "Member": "Member", "Halted": "Halted"}
# The input rows of Table 12.3 and the row names of the model.
ROWS = {
    "Start with restored state": "Start",
    "Link up": "LinkUp",
    "Link down": "LinkDown",
    "`LinkInit`, `LinkReply`": "LinkInit",
    "`Hello`, `Auth`": "Hello",
    "Chunk of a call stream": "CallChunk",
    "Chunk of a channel stream": "ChanChunk",
    'Time event "reset nonces"': "TimeReset",
    'Time event "rotate key epoch"': "TimeRotate",
    "Storage write result": "WriteResult",
    "Retained store read result": "RetainedRead",
    "Host key operation result": "KeyResult",
    "Operation: read the identity, read the bus state": "OpRead",
    "Operation of a node without a bus: create a bus, pairing code, invitation": "OpNoBus",
    "Operation: begin and complete a root change": "OpRootChange",
    "Operation: read the retained publications": "OpReadRetained",
    "Any other operation of a member": "OpMember",
    "Operation of the root device": "OpRoot",
}

errors = []


def ids(text):
    found = set(re.findall(r"R-[A-Z]+-\d+", text))
    for area, lo, hi in re.findall(r"R-([A-Z]+)-(\d+)\.\.(\d+)", text):
        found.update(f"R-{area}-{n}" for n in range(int(lo), int(hi) + 1))
    return found


def spec_table():
    start = REQ.index("Table 12.3. ")
    lines = REQ[start:].splitlines()[1:]
    while lines and not lines[0].startswith("|"):
        lines = lines[1:]
    rows = []
    for l in lines:
        if not l.startswith("|"):
            break
        rows.append(l)
    out = {}
    header = [c.strip() for c in rows[0].strip("|").split("|")]
    cols = [STATES[h] for h in header[1:]]
    for l in rows[2:]:
        cells = [c.strip() for c in l.strip("|").split("|")]
        label = cells[0]
        row = ROWS.get(label, label.strip("`"))
        for col, cell in zip(cols, cells[1:]):
            out[(row, col)] = ids(cell)
    return out


def model_table(name):
    m = re.search(r"pure val " + name + r"[^=]*=\s*Map\((.*?)\n  \)", TABLE_QNT, re.S)
    if not m:
        errors.append(f"table.qnt: no {name}")
        return {}
    out = {}
    for row, col, body in re.findall(r'\(\s*"(\w+)"\s*,\s*"(\w+)"\s*\)\s*->\s*(Set\([^)]*\)|"[^"]*")', m.group(1)):
        out[(row, col)] = ids(body) if body.startswith("Set") else body.strip('"')
    return out


spec = spec_table()
table = model_table("TABLE")
abstract = model_table("ABSTRACT")

spec_rows = {r for r, _ in spec}
table_rows = {r for r, _ in table} | {r for r, _ in abstract}
for r in sorted(spec_rows - table_rows):
    errors.append(f"row {r} of Table 12.3 is not in TABLE")
for r in sorted(table_rows - spec_rows):
    errors.append(f"row {r} of TABLE is not in Table 12.3")
for key in sorted(spec):
    if key in abstract:
        if key in table:
            errors.append(f"cell {key} is both compared and abstract")
        continue
    if key not in table:
        errors.append(f"cell {key} is not in TABLE")
    elif table[key] != spec[key]:
        errors.append(f"cell {key}: Table 12.3 names {sorted(spec[key])}, TABLE names {sorted(table[key])}")

dispatched = set(re.findall(r'\b(?:r|i\.row|row) == "(\w+)"', CORE))
for r in sorted(dispatched - table_rows):
    errors.append(f"core.qnt dispatches on {r}, which is not a row of TABLE")

for key in sorted(abstract):
    print(f"abstract  {key[0]:14} {key[1]:10} {abstract[key]}")
for e in errors:
    print("FAIL", e)
print(f"{len(spec)} cells, {len(abstract)} abstract, {len(errors)} errors")
sys.exit(1 if errors else 0)

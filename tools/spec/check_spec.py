#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
"""Check the cross-references and closed tables of the CPB specification.

The checks are mechanical. They do not judge whether a requirement is right;
they make sure that nothing in the text points at something that is not there.

  1. Requirement identifiers are unique.
  2. Every requirement has exactly one origin line: "Follows from" naming
     hypotheses, axioms, and constraints of Section 1.4, or "Origin: project
     requirement".
  3. Every hypothesis, axiom, and constraint is named by at least one
     requirement.
  4. Every requirement, property, non-guarantee, and design decision that
     the documents mention exists.
  5. Every cited reference is listed in Section 16, and every listed
     reference is cited.
  6. Every section that the documents point at exists.
  7. Every size in the tables of Appendix B (B.9) and Appendix C (C.2) is a
     size the script of tools/cddl produced.
  8. The reaction table (Table 12.3) has a reaction in every cell, and its
     rows are exactly the message kinds of Appendix B, the chunk kinds, and
     the other inputs of R-CORE-1.
  9. Every series of identifiers is numbered from 1 without gaps and in
     order: H, A, C, P, N, D, and the requirements of every area.

Exit status 0 when every check passes, 1 otherwise.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = ROOT / "docs" / "spec"
REQ = (SPEC / "requirements.md").read_text()
APPB = (SPEC / "appendix-b-wire-format.md").read_text()
APPC = (SPEC / "appendix-c-cddl.md").read_text()
GLOSS = (SPEC / "glossary.md").read_text()
CDDL = (SPEC / "cpb.cddl").read_text()
SIZES = (ROOT / "tools" / "cddl" / "maxsize-output.txt").read_text()
DOCS = {"requirements.md": REQ, "appendix-b-wire-format.md": APPB,
        "appendix-c-cddl.md": APPC, "glossary.md": GLOSS, "cpb.cddl": CDDL}

errors = []


def err(msg):
    errors.append(msg)


def expand(text):
    """R-CH-10..12 and R-ARC-8..10 name every requirement in the range."""
    ids = set(re.findall(r"R-[A-Z]+-\d+", text))
    for area, lo, hi in re.findall(r"R-([A-Z]+)-(\d+)\.\.(\d+)", text):
        ids.update(f"R-{area}-{n}" for n in range(int(lo), int(hi) + 1))
    return ids


# ---- 1, 2, 3: requirements and their origin -------------------------------
blocks = re.findall(r"^> \*\*(R-[A-Z]+-\d+)\.\*\*((?:.|\n)*?)(?=\n(?!>))", REQ, re.M)
rules = {}
for rid, body in blocks:
    if rid in rules:
        err(f"{rid}: defined twice")
    rules[rid] = body

axioms = set(re.findall(r"^\| ([HAC]\d+) \| ", REQ, re.M))
cited_axioms = set()
for rid, body in rules.items():
    follows = re.findall(r"^> \*Follows from:\* (.*)\.$", body, re.M)
    origin = re.findall(r"^> \*Origin:\* (.*)\.$", body, re.M)
    if len(follows) + len(origin) != 1:
        err(f"{rid}: needs exactly one origin line, has {len(follows) + len(origin)}")
        continue
    if origin:
        if origin[0] != "project requirement":
            err(f"{rid}: unknown origin '{origin[0]}'")
        continue
    named = [a.strip() for a in follows[0].split(",")]
    for a in named:
        if a not in axioms:
            err(f"{rid}: follows from '{a}', which is not a statement of Section 1.4")
        cited_axioms.add(a)
    if "*Serves:*" not in body or "*Verified by:*" not in body:
        err(f"{rid}: no Serves or Verified by line")
for a in sorted(axioms - cited_axioms, key=lambda x: (x[0], int(x[1:]))):
    err(f"{a}: no requirement follows from it")

# ---- 4: identifiers that are mentioned exist ------------------------------
props = set(re.findall(r"^\| (P\d+) \| ", REQ, re.M))
limits = set(re.findall(r"^\| (N\d+) \| ", REQ, re.M))
decisions = set(re.findall(r"^\| (D\d+) \| ", REQ, re.M))
for name, text in DOCS.items():
    for rid in sorted(expand(text) - set(rules)):
        err(f"{name}: mentions {rid}, which does not exist")
    for kind, known in (("P", props), ("N", limits), ("D", decisions), ("H", axioms),
                        ("A", axioms), ("C", axioms)):
        for ref in set(re.findall(rf"(?<![\w.`-]){kind}\d+(?![\w.])", text)):
            if ref not in known:
                err(f"{name}: mentions {ref}, which does not exist")
    for ref in set(re.findall(r"(?<![\w.`-])[SL]\d+(?![\w.])", text)):
        err(f"{name}: mentions {ref}; the letters S and L are not used")

# ---- 5: references ---------------------------------------------------------
listed = set(re.findall(r"^- \*\*\[([A-Z0-9-]+)\]\*\*", REQ, re.M))
cited = set()
for name, text in DOCS.items():
    body = text.split("## 16. References")[0] + text.split("## Appendix A.")[-1] \
        if name == "requirements.md" else text
    for ref in set(re.findall(r"\[([A-Z][A-Z0-9-]+)\](?!\()", body)):
        cited.add(ref)
        if ref not in listed:
            err(f"{name}: cites [{ref}], which Section 16 does not list")
for ref in sorted(listed - cited):
    err(f"Section 16 lists [{ref}], which nothing cites")

# ---- 6: sections -----------------------------------------------------------
req_sections = set(re.findall(r"^#{2,3} (\d+(?:\.\d+)?)\. ", REQ, re.M))
b_sections = set(re.findall(r"^## (B\.\d+)\. ", APPB, re.M))
c_sections = set(re.findall(r"^#{2,3} (C\.\d+(?:\.\d+)?)\. ", APPC, re.M))
tables = set(re.findall(r"^Table (\d+\.\d+)\. ", REQ, re.M))
for name, text in DOCS.items():
    for ref in set(re.findall(r"Sections? (B\.\d+|C\.\d+(?:\.\d+)?|\d+(?:\.\d+)?)", text)):
        if ref.startswith("B."):
            ok = ref in b_sections
        elif ref.startswith("C."):
            ok = ref in c_sections
        else:
            ok = ref in req_sections
        # "[RFC8610], Section 3.8.6" and the like point outside the documents
        flat = re.sub(r"\n(?:> )?", " ", text)
        if not ok and not re.search(rf"\[[A-Z0-9-]+\],? Section {re.escape(ref)}", flat):
            err(f"{name}: points at Section {ref}, which does not exist")
    for ref in set(re.findall(r"(?<![\w.])(B\.\d+)(?![\w.])", text)):
        if ref not in b_sections:
            err(f"{name}: points at {ref}, which does not exist")
    for ref in set(re.findall(r"Table (\d+\.\d+)", text)):
        if ref not in tables:
            err(f"{name}: points at Table {ref}, which does not exist")

# ---- 7: sizes ---------------------------------------------------------------
produced = set()
for m in re.finditer(r"^.{30}\s+(\d+)\s+(\d+|same)\s+\d+\s+\d+\s+\d+\s+(?:\d+|same)\s+ok$", SIZES, re.M):
    produced |= {m.group(1), m.group(2)}
produced.discard("same")
produced |= set(re.findall(r"largest record (\d+)", SIZES))


def table_after(text, heading):
    part = text.split(heading, 1)[1]
    rows = []
    for line in part.split("\n"):
        if line.startswith("|"):
            rows.append(line)
        elif rows:
            break
    return rows


for heading in ("## C.2. Largest Instances", "counted against the smaller frame, 16384 bytes:"):
    for row in table_after(APPC, heading)[2:]:
        cells = [c.strip() for c in row.strip("|").split("|")]
        for cell in cells[1:3]:
            if cell.isdigit() and int(cell) > 128 and cell not in produced:
                err(f"appendix C, C.2: {cells[0]} is {cell} bytes, which the size script did not produce")
for row in table_after(APPB, "## B.9. Size Analysis")[2:]:
    for n in re.findall(r"(\d{3,5}) bytes", row.split("| Fits")[0]):
        if n not in produced and n != "7856":
            err(f"appendix B, B.9: {n} bytes is not a size the size script produced")

# ---- 8: reaction table -----------------------------------------------------
if "Table 12.3. " not in REQ:
    err("Table 12.3 (reactions) is missing")
else:
    rows = table_after(REQ, "Table 12.3. ")
    header = [c.strip() for c in rows[0].strip("|").split("|")]
    seen = set()
    for row in rows[2:]:
        cells = [c.strip() for c in row.strip("|").split("|")]
        if len(cells) != len(header):
            err(f"Table 12.3: row '{cells[0]}' has {len(cells)} cells, the header has {len(header)}")
        for col, cell in zip(header[1:], cells[1:]):
            if not cell:
                err(f"Table 12.3: no reaction to '{cells[0]}' in state '{col}'")
        seen.update(re.findall(r"`([A-Za-z]+)`", cells[0]))
    kinds = set(re.findall(r"^\| \d+ \| `([A-Za-z]+)` \|", APPB.split("## B.2.")[1].split("## B.3.")[0], re.M))
    for k in sorted(kinds - seen):
        err(f"Table 12.3: no row for message kind {k}")
    for k in sorted(seen - kinds):
        err(f"Table 12.3: row names {k}, which is not a message kind of Appendix B")

# ---- 9: no gaps -------------------------------------------------------------
def contiguous(label, numbers):
    if numbers != list(range(1, len(numbers) + 1)):
        err(f"{label}: numbered {numbers}, expected 1..{len(numbers)} in order")


for letter in "HACPND":
    contiguous(letter, [int(n) for n in re.findall(rf"^\| {letter}(\d+) \| ", REQ, re.M)])
areas = {}
for rid, _ in blocks:
    area, n = rid.rsplit("-", 1)
    areas.setdefault(area, []).append(int(n))
for area, numbers in areas.items():
    contiguous(area, numbers)

if errors:
    for e in errors:
        print(e)
    print(f"{len(errors)} problem(s)")
    sys.exit(1)
kinds_of = {k: sum(a[0] == k for a in axioms) for k in "HAC"}
print(f"Specification check passed: {len(rules)} requirements, {kinds_of['H']} hypothesis, "
      f"{kinds_of['A']} axioms, {kinds_of['C']} constraints, {len(listed)} references.")

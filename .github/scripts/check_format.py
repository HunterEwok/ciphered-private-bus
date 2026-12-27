#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks docs/spec/format.toml, format-rules.toml and format.md and builds docs/spec/format-schema.json.

format.toml holds the bytes of the format and format-rules.toml what a device does with them;
format_data.py and format_rules.py read and check them, and format_sizes.py computes the numbers that
their texts state. format.md is the frame of the two: it keeps the numbered sections, and each names
the data it stands for in one paragraph:

    *Types:* `MessageHeader`. *Topics:* `message_header`. *Tables:* `[limits]`.

The program checks that in format.md:

  * the Contents list every heading, and every reference to a section or appendix names one that exists;
  * the types and topics that a section names are those whose `section` it is;
  * every table that a section names exists, and every table of the data is named;
  * every section of the parts that the data define names its data, and holds no table and no
    structure of its own;
  * the sentences with a key word of BCP 14 are the statements that format-rules.toml has for their
    section;
  * every reference that the document or the data cite is in Section 17;
  * the versions, and the sentence that gives the data files precedence, are there;
  * Appendix B.2 names every step of the state model models/bus/bus.pyv once, with the states and
    inputs of format-rules.toml it does, or none.

Last it builds the schema from format.toml and compares it byte for byte with
docs/spec/format-schema.json.

  check_format.py               check the data, the document and the schema file
  check_format.py --write       check the data and the document and write the schema file
  check_format.py --bus PATH    take the steps of the state model from PATH
"""

from __future__ import annotations

import argparse
import itertools
import re
import sys
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any

import document_text as texts
import format_data
import format_rules
import format_sizes
from format_model import FormatError, Model, build_schema

ROOT = Path(__file__).resolve().parents[2]
DOC = ROOT / "docs" / "spec" / "format.md"
DATA = ROOT / "docs" / "spec" / "format.toml"
RULES = ROOT / "docs" / "spec" / "format-rules.toml"
API = ROOT / "docs" / "spec" / "api.toml"
SCHEMA = ROOT / "docs" / "spec" / "format-schema.json"
BUS_MODEL = ROOT / "models" / "bus" / "bus.pyv"

Table = dict[str, Any]
Pair = tuple[str, str]

HEADING = re.compile(r"^#{2,3} (?:Appendix )?((?:\d+|[A-Z])(?:\.\d+)*)\. (.+)$")
# The parts of the document that stand for data: Sections 3 to 14 and 16, Appendices A and C.
FRAME = {"3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "16", "A", "C"}
POINTER = re.compile(r"\*(Types|Topics|Tables):\*")
POINTED = re.compile(r"`([^`]+)`")
TABLE_NAME = re.compile(r"\[([\w.\- ]+)\]|\[\[([\w.\- ]+)\]\]")
# The sections of a data file that other pointers than `*Tables:*` name.
OWN_POINTERS = {"types", "topics"}
SCHEMA_LINK = "(format-schema.json)"
PRECEDENCE = "Where this document and the data files differ, the data files take precedence."
REFERENCES = "17"
REFERENCE = re.compile(r"\[([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*)\](?!\()")
STEPS = "B.2"
NO_ROW = "none"
MODEL_STEP = re.compile(r"^transition ([a-z_0-9]+)\(", re.MULTILINE)
CODE_NAME = re.compile(r"`([a-z_0-9]+)`")
# How far back a reference to another document ("[RFC8446], Section 4") is looked for, and how much
# text before a reference the messages show.
REFERENCE_LOOKBEHIND = 20
REFERENCE_CONTEXT = 40


def sections(document: str) -> dict[str, str]:
    """The text of each numbered section without its subsections, by its number."""
    found: dict[str, str] = {}
    number = ""
    for line in document.splitlines():
        heading = HEADING.match(line)
        if heading:
            number = heading.group(1)
            found[number] = ""
        elif line.startswith("#"):
            number = ""
        elif number:
            found[number] += line + "\n"
    return found


# --------------------------------------------------------------------------- headings and references


def check_contents(document: str, problems: list[str]) -> None:
    """The Contents list every heading of the sections and the appendices, in order, as they read."""
    lines = document.splitlines()
    if "## Contents" not in lines:
        problems.append("the document has no Contents")
        return
    listed = []
    for line in lines[lines.index("## Contents") + 1 :]:
        if line.startswith("#"):
            break
        item = re.fullmatch(r"\s*- (.+)", line)
        if item:
            # A top-level entry escapes its number ("1\. Introduction") so that Markdown does not
            # read it as an ordered list.
            listed.append(re.sub(r"^(\d+)\\\.", r"\1.", item.group(1).strip()))
    headings = [m.group(1) for m in (re.fullmatch(r"#{2,3} ((?:\d|Appendix ).*)", line) for line in lines) if m]
    for entry, heading in itertools.zip_longest(listed, headings, fillvalue="(none)"):
        if entry != heading:
            problems.append(f"Contents: lists '{entry}' where the heading is '{heading}'")
            break


REF_ITEM = r"(?:[A-Z]|\d+)(?:\.\d+)*(?![A-Za-z0-9])"
REF_RE = re.compile(rf"(Sections?|Appendix) ({REF_ITEM}(?:(?:, | and |-){REF_ITEM})*)")
EXTERNAL_BEFORE = re.compile(r"(\[[A-Za-z0-9\-]+\],?|USB 2\.0,|RFC \d+,?)\s*\(?$")


def check_section_references(document: str, problems: list[str]) -> None:
    known = set(sections(document))
    flat = " ".join(document.split())
    for m in REF_RE.finditer(flat):
        if EXTERNAL_BEFORE.search(flat[max(0, m.start() - REFERENCE_LOOKBEHIND) : m.start()]):
            continue
        for number in re.split(r", | and |-", m.group(2)):
            if number not in known:
                context = flat[max(0, m.start() - REFERENCE_CONTEXT) : m.end()]
                problems.append(f"reference to {m.group(1).rstrip('s')} {number}, which does not exist: '{context}'")


def check_references(document: str, data: Table, rules: Table, problems: list[str]) -> None:
    """Every document that the format cites is in the list of Section 17."""
    listed = {
        m.group(1)
        for number, text in sections(document).items()
        if number.split(".")[0] == REFERENCES
        for m in re.finditer(rf"^- {REFERENCE.pattern}", text, re.MULTILINE)
    }
    cited = {DOC.name: document, DATA.name: "\n".join(strings(data)), RULES.name: "\n".join(strings(rules))}
    for name, text in cited.items():
        missing = sorted(set(REFERENCE.findall(text)) - listed)
        problems.extend(f"{name} cites [{entry}], which Section {REFERENCES} does not list" for entry in missing)


strings = format_sizes.strings


# --------------------------------------------------------------------------- the data of a section


def pointers(text: str) -> dict[str, list[str]]:
    """The names in the paragraph of a section that names its data, by what they are."""
    paragraph = next((p for p in text.split("\n\n") if POINTER.match(p.lstrip())), "")
    parts = POINTER.split(" ".join(paragraph.split()))
    return {kind: POINTED.findall(names) for kind, names in zip(parts[1::2], parts[2::2], strict=True)}


def table_path(name: str) -> str | None:
    """The path of a table written as TOML writes it: `[limits]` or `[[outcomes]]`."""
    match = TABLE_NAME.fullmatch(name)
    return (match.group(1) or match.group(2)) if match else None


def has_table(data: Table, name: str) -> bool:
    entry: Any = data
    for part in (table_path(name) or "").split("."):
        if not isinstance(entry, dict) or part not in entry:
            return False
        entry = entry[part]
    return isinstance(entry, list) == name.startswith("[[")


def check_entries(kind: str, entries: Table, named: dict[str, dict[str, list[str]]], problems: list[str]) -> None:
    """The types or topics that each section names are those that name it."""
    right = Counter((entry["section"], name) for name, entry in entries.items())
    found = Counter((number, name) for number, names in named.items() for name in names.get(kind, []))
    what = kind.lower().rstrip("s")
    for number, name in sorted((right - found).keys()):
        text = f"does not name the {what} {name}" if number in named else f"of the {what} {name} does not exist"
        problems.append(f"Section {number} {text}")
    for number, name in sorted((found - right).keys()):
        problems.append(f"Section {number} names the {what} {name}, which is not of this section")


def check_tables(data: Table, rules: Table, named: dict[str, dict[str, list[str]]], problems: list[str]) -> None:
    """Every table a section names exists, and every table of the data is named, whole or in its parts."""
    paths = set()
    for number, names in named.items():
        for name in names.get("Tables", []):
            if not has_table(data, name) and not has_table(rules, name):
                problems.append(f"Section {number} names the table {name}, which the data do not have")
            paths.add(table_path(name))
    for source in (data, rules):
        for top, entry in source.items():
            parts = {f"{top}.{part}" for part in entry} if isinstance(entry, dict) else {top}
            if top not in OWN_POINTERS and top not in paths and not parts <= paths:
                problems.append(f"no section names the table [{top}]")


def check_frame(document: str, data: Table, rules: Table, problems: list[str]) -> None:
    text_of = sections(document)
    named = {number: pointers(text) for number, text in text_of.items()}
    check_entries("Types", data["types"], named, problems)
    check_entries("Topics", rules["topics"], named, problems)
    check_tables(data, rules, named, problems)
    for number, text in text_of.items():
        if number.split(".")[0] not in FRAME:
            continue
        has_parts = any(other.startswith(f"{number}.") for other in text_of)
        if not has_parts and not named[number] and SCHEMA_LINK not in text:
            problems.append(f"Section {number} does not name its data")
        if re.search(r"^(\||```)", text, re.MULTILINE):
            problems.append(f"Section {number} holds a table or a structure, which belongs in the data")


# --------------------------------------------------------------------------- versions


def check_versions(document: str, data: Table, problems: list[str]) -> None:
    flat = " ".join(document.split())
    wire = data["format"]
    for phrase in (
        f"specification version {wire['specification_version']} ",
        f"`major_version = {wire['major_version']}`, `minor_version = {wire['minor_version']}`",
        PRECEDENCE,
    ):
        if phrase not in flat:
            problems.append(f"the document does not say: {phrase.strip()}")


# --------------------------------------------------------------------------- the state model


def split_names(cell: str) -> list[str]:
    return [name.strip() for name in cell.split(",") if name.strip()]


def step_rows(document: str) -> list[list[str]]:
    rows = [texts.table_cells(u.text) for u in texts.units(document) if u.section == STEPS and u.table_row]
    return rows[1:]


def outcome_pairs(rules: Table) -> set[Pair]:
    """Every pair of the name of a state and an input that has an outcome."""
    return {
        (rules["states"][state]["name"], given)
        for outcome in rules["outcomes"]
        for state in outcome["states"]
        for given in outcome["inputs"]
    }


def check_model_steps(document: str, pairs: set[Pair], bus: str, problems: list[str]) -> None:
    """Appendix B.2: one row for each step of the state model, naming the states and inputs whose outcome
    it does, or none, with a note on why."""
    steps = MODEL_STEP.findall(bus)
    named: Counter[str] = Counter()
    for step, rows, note in step_rows(document):
        names = CODE_NAME.findall(step)
        where = f"Appendix {STEPS}: row {step}"
        if len(names) != 1 or names[0] not in steps:
            problems.append(f"{where}: does not name one transition of the state model")
            continue
        named[names[0]] += 1
        if rows == NO_ROW:
            if not note:
                problems.append(f"{where}: names no state and input and has no note")
            continue
        for entry in rows.split(";"):
            states, _colon, inputs = entry.partition(":")
            found = list(itertools.product(split_names(states), CODE_NAME.findall(inputs)))
            if not found:
                problems.append(f"{where}: the entry {entry.strip()!r} names no state and input")
            problems.extend(
                f"{where}: the rules have no outcome for {s} and {i}" for s, i in found if (s, i) not in pairs
            )
    for step in steps:
        if named[step] != 1:
            problems.append(f"Appendix {STEPS}: the state model step {step} has {named[step]} rows, not one")


# --------------------------------------------------------------------------- main


def document_errors(document: str, data: Table, rules: Table, bus: str) -> list[str]:
    problems: list[str] = []
    check_contents(document, problems)
    check_section_references(document, problems)
    check_references(document, data, rules, problems)
    check_frame(document, data, rules, problems)
    check_versions(document, data, problems)
    check_model_steps(document, outcome_pairs(rules), bus, problems)
    problems.extend(format_rules.compare(rules, document))
    return problems


def schema_errors(path: Path, data: Model, *, write: bool = False) -> list[str]:
    built = build_schema(data)
    if write:
        path.write_text(built, encoding="utf-8")
    elif not path.exists():
        return [f"{path.name} is missing; run check_format.py --write"]
    elif path.read_text(encoding="utf-8") != built:
        return [f"{path.name} differs from the one built from format.toml; run check_format.py --write"]
    return []


def errors(args: argparse.Namespace) -> list[str]:
    """The faults of the data, or else those of the document and the schema file."""
    problems: list[str] = []
    try:
        data = format_data.read(args.data)
        problems.extend(f"{args.data.name}: {problem}" for problem in format_data.errors(data))
        rules = format_rules.read(args.rules, data.raw, tomllib.loads(API.read_text(encoding="utf-8")))
        problems.extend(f"{args.rules.name}: {problem}" for problem in format_rules.errors(rules))
    except (FormatError, tomllib.TOMLDecodeError) as exc:
        return [f"the data: {exc}"]
    if problems:
        return problems
    document = args.doc.read_text(encoding="utf-8")
    problems = document_errors(document, data.raw, rules.raw, args.bus.read_text(encoding="utf-8"))
    stated = {
        format_sizes.DOCUMENT: document,
        format_sizes.DATA: " ".join(strings(data.raw)),
        format_sizes.RULES: " ".join(strings(rules.raw)),
    }
    problems.extend(format_sizes.errors(data, stated))
    return problems or schema_errors(args.schema, data, write=args.write)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="write docs/spec/format-schema.json")
    parser.add_argument("--doc", type=Path, default=DOC)
    parser.add_argument("--data", type=Path, default=DATA)
    parser.add_argument("--rules", type=Path, default=RULES)
    parser.add_argument("--schema", type=Path, default=SCHEMA)
    parser.add_argument("--bus", type=Path, default=BUS_MODEL, help="the state model whose steps Appendix B.2 names")
    problems = errors(parser.parse_args(argv))
    if problems:
        print("Format check failed:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    print("Format check passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

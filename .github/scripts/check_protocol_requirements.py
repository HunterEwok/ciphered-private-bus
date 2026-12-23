#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks the table that ties every requirement of the application protocols to its tests.

tests/application-protocols.toml has one row for each requirement of
docs/spec/application-protocols.md, in four kinds:

  * [[keyword]]: each sentence that holds a key word of BCP 14 in capitals;
  * [[statement]]: each other sentence of Sections 2 to 7 that says what a device discards, sends,
    executes or takes a message for, by the words of STATEMENT;
  * [[table_row]]: each row of the tables of outcomes (3.5), of the responder (3.6), of errors (3.9),
    of receipts (6.1) and of failures (Appendix B), by its first cell;
  * [[example]]: each section of Appendix A.

Each row has a permanent identifier, the place of its requirement in the text and the tests that
check it, or says in `outside` why no test can check it through include/cpb_application_protocols.h;
`awaits` and `not_reached` mean what they mean in tests/requirements.toml. The program checks that
every requirement has exactly one row and every row a requirement, that the tests exist, and that
every row and section the tests cite exists.

  check_protocol_requirements.py            check the table
  check_protocol_requirements.py --missing  also print a row for each requirement that has none
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from check_requirements import (
    CITATION,
    KEY_WORDS,
    OUTSIDE_PARTIES,
    ROOT,
    Result,
    Unit,
    check_coverage,
    citing_files,
    keyword_units,
    normalize_space,
    sections_of,
    table_cells,
    toml_text,
    units,
)

TABLE = ROOT / "tests" / "application-protocols.toml"
DOCUMENT = ROOT / "docs" / "spec" / "application-protocols.md"
TEST_FOLDER = "tests/application-protocols/"

STATEMENT = re.compile(
    r"\b(?:discards|is malformed|only when|only to|only about|only the protocols|instead|sends nothing|ignores"
    r"|counts once|at most one|outcome is|reads it as|unchanged|greater than all|executes no copy"
    r"|executed at most once|not executed|does not execute|answers every copy|carries the ExchangeId"
    r"|remembers the ExchangeId|same bytes|lie in|makes the name|applies the smaller|asked for"
    r"|finishes the requests|decides the exchange|number of data packets of the message|always fits"
    r"|(?:is|are) one data packet)\b"
)
FIRST_RULE_SECTION = 2
LAST_RULE_SECTION = 7
FAILURES = "B"
FAILURES_HEADING = "Appendix B"
TABLE_SECTIONS = ("3.5", "3.6", "3.9", "6.1", FAILURES)
# The first cells of the header rows of those tables.
HEADERS = ("Outcome", "Line", "Code", "Receipt", "Event")
EXAMPLE_SECTION = re.compile(r"^A\.\d+$")

PREFIXES = {"keyword": "P-", "statement": "S-", "table_row": "L-", "example": "E-"}
FIELDS = {
    "keyword": ("id", "section", "phrase", "party", "tests", "outside", "awaits", "not_reached"),
    "statement": ("id", "section", "phrase", "party", "tests", "outside", "awaits", "not_reached"),
    "table_row": ("id", "section", "first_cell", "tests", "outside", "awaits", "not_reached"),
    "example": ("id", "section", "tests", "outside", "awaits", "not_reached"),
}
# Whom a requirement binds: a device through its library, or somebody the interface does not reach.
PARTIES = ("device", *OUTSIDE_PARTIES, "designer")
IDENTIFIER = re.compile(r"^[A-Z]-\d{3}$")
CITED_SECTIONS = re.compile(
    r"\bapplication-protocols\.md (?P<sections>(?:[AB]|\d+)(?:\.\d+)*(?:(?:, | and | to )(?:[AB]|\d+)(?:\.\d+)*)*)\b"
)
SECTION_SEPARATOR = re.compile(r", | and | to ")


@dataclass(frozen=True)
class Requirement:
    """One requirement of the text: its kind, its section, and its sentence or first cell."""

    kind: str
    section: str
    text: str


def plain_section(section: str) -> str:
    return FAILURES if section.startswith(FAILURES_HEADING) else section


def is_statement(unit: Unit) -> bool:
    top = unit.section.split(".")[0]
    in_rules = top.isdigit() and FIRST_RULE_SECTION <= int(top) <= LAST_RULE_SECTION
    return in_rules and not unit.table_row and not KEY_WORDS.search(unit.text) and bool(STATEMENT.search(unit.text))


def requirements_of(document: str) -> list[Requirement]:
    """Every requirement of the document, kind by kind, in the order of the text."""
    found = [Requirement("keyword", unit.section, unit.text) for unit in keyword_units(document)]
    every_unit = units(document)
    found.extend(Requirement("statement", unit.section, unit.text) for unit in every_unit if is_statement(unit))
    for unit in every_unit:
        section = plain_section(unit.section)
        first_cell = table_cells(unit.text)[0] if unit.table_row else ""
        if unit.table_row and section in TABLE_SECTIONS and first_cell not in HEADERS:
            found.append(Requirement("table_row", section, first_cell))
    examples = sorted(section for section in sections_of(document) if EXAMPLE_SECTION.match(section))
    found.extend(Requirement("example", section, "") for section in examples)
    return found


def matches(kind: str, row: dict[str, Any], requirement: Requirement) -> bool:
    if requirement.kind != kind or requirement.section != row.get("section"):
        return False
    if kind == "table_row":
        return requirement.text == row.get("first_cell")
    if kind == "example":
        return True
    phrase = normalize_space(str(row.get("phrase", "")))
    return bool(phrase) and phrase in requirement.text


def rows_of(table: dict[str, Any]) -> Iterator[tuple[str, str, dict[str, Any]]]:
    """Every row with its kind and the place to name it by."""
    for kind in FIELDS:
        for number, row in enumerate(table.get(kind, []), 1):
            yield kind, f"{TABLE.name} {kind} row {number} ({row.get('id', '')})", row


def check_shape(kind: str, where: str, row: dict[str, Any], seen: set[str], result: Result) -> None:
    result.errors.extend(f"{where}: unknown field {name}" for name in sorted(set(row) - set(FIELDS[kind])))
    identifier = str(row.get("id", ""))
    if not IDENTIFIER.match(identifier) or not identifier.startswith(PREFIXES[kind]):
        result.errors.append(f"{where}: the identifier {identifier!r} is not {PREFIXES[kind]}<three digits>")
    if identifier in seen:
        result.errors.append(f"{where}: the identifier has a second row")
    seen.add(identifier)
    party = row.get("party", "device")
    if party not in PARTIES:
        result.errors.append(f"{where}: the party {party!r} is none of {', '.join(PARTIES)}")
    elif party != "device" and not row.get("outside"):
        result.errors.append(f"{where}: a requirement on the {party} says in no outside why no test checks it")


def missing_row(requirement: Requirement) -> str:
    lines = [f"[[{requirement.kind}]]", f'id = "{PREFIXES[requirement.kind]}"']
    lines.append(f"section = {toml_text(requirement.section)}")
    if requirement.kind == "table_row":
        lines.append(f"first_cell = {toml_text(requirement.text)}")
    elif requirement.kind != "example":
        lines.append(f"phrase = {toml_text(requirement.text)}")
    return "\n".join([*lines, "tests = []", ""])


def check(table: dict[str, Any], document: str, files: dict[str, str]) -> Result:
    result = Result(errors=[], untested=[], missing=[])
    result.errors.extend(f"{TABLE.name}: unknown kind of row [[{kind}]]" for kind in sorted(set(table) - set(FIELDS)))
    requirements = requirements_of(document)
    covered: set[int] = set()
    seen: set[str] = set()
    for kind, where, row in rows_of(table):
        check_shape(kind, where, row, seen, result)
        hits = [index for index, requirement in enumerate(requirements) if matches(kind, row, requirement)]
        if len(hits) != 1:
            result.errors.append(f"{where}: {len(hits)} requirements of section {row.get('section')} fit it")
        elif hits[0] in covered:
            result.errors.append(f"{where}: its requirement has a second row")
        covered.update(hits)
        check_coverage(where, row, files, result)
    for index, requirement in enumerate(requirements):
        if index not in covered:
            place = f"{requirement.kind} row for {requirement.section}"
            result.errors.append(f"{TABLE.name}: no {place}: {requirement.text}")
            result.missing.append(missing_row(requirement))
    result.errors.extend(wrong_citations(files, seen, sections_of(document)))
    return result


def wrong_citations(files: dict[str, str], identifiers: set[str], sections: set[str]) -> Iterator[str]:
    """An error for each row and each section that the tests cite and that does not exist."""
    known = {plain_section(section) for section in sections}
    for name, text in files.items():
        for number, line in enumerate(text.splitlines(), 1):
            if name.startswith(TEST_FOLDER):
                for identifier in CITATION.findall(line):
                    if identifier not in identifiers:
                        yield f"{name}:{number}: cites {identifier}, which no row of {TABLE.name} has"
            for cited in CITED_SECTIONS.finditer(line):
                for section in SECTION_SEPARATOR.split(cited.group("sections")):
                    if section not in known:
                        yield f"{name}:{number}: cites section {section}, which {DOCUMENT.name} does not have"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--missing", action="store_true", help="print a row for each requirement without one")
    arguments = parser.parse_args(argv)
    with TABLE.open("rb") as handle:
        table = tomllib.load(handle)
    result = check(table, DOCUMENT.read_text(encoding="utf-8"), citing_files())
    if arguments.missing:
        print("\n".join(result.missing))
    total = sum(len(table.get(kind, [])) for kind in FIELDS)
    untested, awaiting = len(result.untested), len(result.awaiting)
    print(f"application protocols: {total} rows, {untested} without a test, {awaiting} awaiting one")
    for line in result.awaiting:
        print(f"awaits: {line}")
    for line in result.untested:
        print(f"error: no test and no reason it is outside the tests: {line}", file=sys.stderr)
    for error in result.errors:
        print(f"error: {error}", file=sys.stderr)
    return 1 if result.errors or result.untested else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

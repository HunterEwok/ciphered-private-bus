#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks the tables that tie every requirement of the application protocols to its tests.

Each document has a table: tests/application-protocols.toml for docs/spec/application-protocols.md,
tests/object-transfer.toml for docs/spec/object-transfer.md and tests/membership-request.toml for
docs/spec/membership-request.md. A table has one row for each requirement of its document, in four kinds:

  * [[keyword]]: each sentence that holds a key word of BCP 14 in capitals;
  * [[statement]]: each other sentence of the sections with rules that says what a device does, by the
    words that the document has for it (`statement` of its Specification below);
  * [[table_row]]: each row of the tables that say what a device does (`table_sections`), by its first
    cell;
  * [[example]]: each section of Appendix A.

Each row has a permanent identifier, which no other table has, the place of its requirement in the
text and the tests that check it, or says in `outside` why no test can check it through
include/cpb_application_protocols.h; `awaits` and `not_reached` mean what they mean in
tests/requirements.toml. The program checks that every requirement has exactly one row and every row
a requirement, that the tests exist, and that every row and section the tests cite exists.

  check_protocol_requirements.py            check the tables
  check_protocol_requirements.py --missing  also print a row for each requirement that has none
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from check_requirements import (
    CITATION,
    OUTSIDE_PARTIES,
    ROOT,
    Result,
    check_coverage,
    citing_files,
    toml_text,
)
from document_text import KEY_WORDS, Unit, keyword_units, normalize_space, sections_of, table_cells, units

TEST_FOLDER = "tests/application-protocols/"
APPENDIX = re.compile(r"^Appendix ([A-Z])\b")
EXAMPLE_SECTION = re.compile(r"^A\.\d+$")


@dataclass(frozen=True)
class Specification:
    """One document of docs/spec/ and how its requirements are told from its other text."""

    name: str
    # The letters that stand before those of the kind in an identifier of its table.
    lead: str
    # The words of a sentence without a key word that says what a device does, and the sections it stands in.
    statement: re.Pattern[str]
    rule_sections: range
    table_sections: tuple[str, ...]
    # The first cells of the header rows of those tables.
    headers: tuple[str, ...]

    @property
    def document(self) -> Path:
        return ROOT / "docs" / "spec" / f"{self.name}.md"

    @property
    def table(self) -> Path:
        return ROOT / "tests" / f"{self.name}.toml"

    def prefix(self, kind: str) -> str:
        return f"{self.lead}{PREFIXES[kind]}"


APPLICATION_PROTOCOLS = Specification(
    name="application-protocols",
    lead="",
    statement=re.compile(
        r"\b(?:discards|is malformed|only when|only to|only about|only the protocols|instead|sends nothing|ignores"
        r"|counts once|at most one|outcome is|reads it as|unchanged|greater than all|executes no copy"
        r"|executed at most once|not executed|does not execute|answers every copy|carries the ExchangeId"
        r"|remembers the ExchangeId|same bytes|lie in|makes the name|applies the smaller|asked for"
        r"|finishes the requests|decides the exchange|number of data packets of the message|always fits"
        r"|(?:is|are) one data packet)\b"
    ),
    rule_sections=range(2, 8),
    table_sections=("3.5", "3.6", "3.9", "6.1", "B"),
    headers=("Outcome", "Line", "Code", "Receipt", "Event"),
)
OBJECT_TRANSFER = Specification(
    name="object-transfer",
    lead="O",
    statement=re.compile(
        r"\b(?:over the bytes of the content alone|A responder answers|answers at once|is empty"
        r"|reads it as|answers the next read|asks for the rest|If it is greater|can thus be read|can exceed"
        r"|comparing `length`|stands in every response|longer than `length`|does not remember"
        r"|no notifications|first line of the table|its own log|at most as long as fits|returns less"
        r"|sends only bytes|If the file|found by the recipient|sets `max_response_length`"
        r"|fills n data packets|only when it is whole|lengthens the interval|neither the object nor"
        r"|asks for the ranges it lacks|no agreement with the source|that is to go on after a restart"
        r"|takes the length of the object|If two of the lengths|has every range|only after the check"
        r"|Nh zero bytes|is `Hash\(ApplicationData\)`|consists of|in increasing order of|in another order"
        r"|no entry changes|does not hold the application data|No offer and no result|the device holds"
        r"|Otherwise the device sends|can ask another|Whoever sends the data|waits a random time"
        r"|which of three cases|does not read it from|reports the malformed data|uses the entry with its own name"
        r"|has approved nothing|16 bytes longer|ApplicationData is 34 bytes|are one data packet long"
        r"|An offer whose|every other response|states nothing|that has a body|no room to take"
        r"|any other byte|checks no more)"
    ),
    rule_sections=range(2, 8),
    table_sections=("3.1", "3.3", "3.4", "4", "5.1", "6.4", "7.2", "7.3", "8", "B"),
    headers=(
        "Answer",
        "Result",
        "Code",
        "Line",
        "Data packets of the response",
        "Case",
        "Message",
        "Limit",
        "What changes",
        "Event",
    ),
)
MEMBERSHIP_REQUEST = Specification(
    name="membership-request",
    lead="M",
    statement=re.compile(
        r"\b(?:answers it with the error|answers every request|is a whole|is the digits of|opens the code as"
        r"|empty body|gives the error|issues a bootstrapping code|names no new device|never gives it to another"
        r"|keeps codes by|holds none|knows as long as|reads it as|is a new exchange|lengthens the interval"
        r"|second one about the same device|no error codes of its own|no notifications|need no such permission"
        r"|holds at most one code|closes the earlier one|the error is `busy`|requester has to last"
        r"|changes neither count|executes it at most once|sends `leave` when|still suspend it|cannot leave with"
        r"|without the device removes it|suspends it anew|forgets the request|sends nothing about|hold the device for"
        r"|does not hold the requests|receive limit for this protocol"
        r"|is always allowed is said|no room to take|the first that holds|without reading the body)"
    ),
    rule_sections=range(2, 8),
    table_sections=("3.3", "3.5", "6.1", "6.2", "7", "B"),
    headers=("State", "Error", "Field or number", "Message", "What changes", "Event"),
)
SPECIFICATIONS = (APPLICATION_PROTOCOLS, OBJECT_TRANSFER, MEMBERSHIP_REQUEST)

PREFIXES = {"keyword": "P-", "statement": "S-", "table_row": "L-", "example": "E-"}
FIELDS = {
    "keyword": ("id", "section", "phrase", "party", "tests", "outside", "awaits", "not_reached"),
    "statement": ("id", "section", "phrase", "party", "tests", "outside", "awaits", "not_reached"),
    "table_row": ("id", "section", "first_cell", "tests", "outside", "awaits", "not_reached"),
    "example": ("id", "section", "tests", "outside", "awaits", "not_reached"),
}
# Whom a requirement binds: a device through its library, or somebody the interface does not reach.
PARTIES = ("device", *OUTSIDE_PARTIES, "designer")
IDENTIFIER_NUMBER = re.compile(r"^\d{3}$")
CITED_SECTIONS = re.compile(
    rf"\b(?P<name>{'|'.join(specification.name for specification in SPECIFICATIONS)})\.md "
    r"(?P<sections>(?:[AB]|\d+)(?:\.\d+)*(?:(?:, | and | to )(?:[AB]|\d+)(?:\.\d+)*)*)\b"
)
SECTION_SEPARATOR = re.compile(r", | and | to ")


@dataclass(frozen=True)
class Requirement:
    """One requirement of the text: its kind, its section, and its sentence or first cell."""

    kind: str
    section: str
    text: str


@dataclass(frozen=True)
class Checked:
    """A document with its text and the rows of its table."""

    specification: Specification
    document: str
    table: dict[str, Any]

    @property
    def table_name(self) -> str:
        return self.specification.table.name

    def rows(self) -> Iterator[tuple[str, str, dict[str, Any]]]:
        """Every row with its kind and the place to name it by."""
        for kind in FIELDS:
            for number, row in enumerate(self.table.get(kind, []), 1):
                yield kind, f"{self.table_name} {kind} row {number} ({row.get('id', '')})", row

    def sections(self) -> set[str]:
        return {plain_section(section) for section in sections_of(self.document)}


def load(specification: Specification) -> Checked:
    with specification.table.open("rb") as handle:
        table = tomllib.load(handle)
    return Checked(specification, specification.document.read_text(encoding="utf-8"), table)


def plain_section(section: str) -> str:
    """The letter of an appendix without sections of its own; any other section as it is."""
    appendix = APPENDIX.match(section)
    return appendix.group(1) if appendix else section


def is_statement(specification: Specification, unit: Unit) -> bool:
    top = unit.section.split(".")[0]
    in_rules = top.isdigit() and int(top) in specification.rule_sections
    return (
        in_rules
        and not unit.table_row
        and not KEY_WORDS.search(unit.text)
        and bool(specification.statement.search(unit.text))
    )


def requirements_of(specification: Specification, document: str) -> list[Requirement]:
    """Every requirement of the document, kind by kind, in the order of the text."""
    found = [Requirement("keyword", unit.section, unit.text) for unit in keyword_units(document)]
    every_unit = units(document)
    found.extend(
        Requirement("statement", unit.section, unit.text) for unit in every_unit if is_statement(specification, unit)
    )
    for unit in every_unit:
        section = plain_section(unit.section)
        first_cell = table_cells(unit.text)[0] if unit.table_row else ""
        if unit.table_row and section in specification.table_sections and first_cell not in specification.headers:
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


def check_shape(prefix: str, kind: str, where: str, row: dict[str, Any], result: Result) -> None:
    result.errors.extend(f"{where}: unknown field {name}" for name in sorted(set(row) - set(FIELDS[kind])))
    identifier = str(row.get("id", ""))
    if not identifier.startswith(prefix) or not IDENTIFIER_NUMBER.match(identifier.removeprefix(prefix)):
        result.errors.append(f"{where}: the identifier {identifier!r} is not {prefix}<three digits>")
    party = row.get("party", "device")
    if party not in PARTIES:
        result.errors.append(f"{where}: the party {party!r} is none of {', '.join(PARTIES)}")
    elif party != "device" and not row.get("outside"):
        result.errors.append(f"{where}: a requirement on the {party} says in no outside why no test checks it")


def missing_row(specification: Specification, requirement: Requirement) -> str:
    lines = [f"[[{requirement.kind}]]", f'id = "{specification.prefix(requirement.kind)}"']
    lines.append(f"section = {toml_text(requirement.section)}")
    if requirement.kind == "table_row":
        lines.append(f"first_cell = {toml_text(requirement.text)}")
    elif requirement.kind != "example":
        lines.append(f"phrase = {toml_text(requirement.text)}")
    return "\n".join([*lines, "tests = []", ""])


def check_table(checked: Checked, files: dict[str, str], result: Result) -> None:
    """Checks the rows of one table against its document and the tests."""
    specification, name = checked.specification, checked.table_name
    result.errors.extend(f"{name}: unknown kind of row [[{kind}]]" for kind in sorted(set(checked.table) - set(FIELDS)))
    requirements = requirements_of(specification, checked.document)
    covered: set[int] = set()
    seen: set[str] = set()
    for kind, where, row in checked.rows():
        check_shape(specification.prefix(kind), kind, where, row, result)
        identifier = str(row.get("id", ""))
        if identifier in seen:
            result.errors.append(f"{where}: the identifier has a second row")
        seen.add(identifier)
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
            result.errors.append(f"{name}: no {place}: {requirement.text}")
            result.missing.append(missing_row(specification, requirement))


def check(tables: list[Checked], files: dict[str, str]) -> Result:
    """Checks every table, and the rows and sections that the tests cite."""
    result = Result(errors=[], untested=[], missing=[])
    for checked in tables:
        check_table(checked, files, result)
    identifiers = {str(row.get("id", "")) for checked in tables for _, _, row in checked.rows()}
    sections = {checked.specification.name: checked.sections() for checked in tables}
    result.errors.extend(wrong_citations(files, identifiers, sections))
    return result


def wrong_citations(files: dict[str, str], identifiers: set[str], sections: dict[str, set[str]]) -> Iterator[str]:
    """An error for each row and each section that the tests cite and that does not exist."""
    for name, text in files.items():
        for number, line in enumerate(text.splitlines(), 1):
            if name.startswith(TEST_FOLDER):
                for identifier in CITATION.findall(line):
                    if identifier not in identifiers:
                        yield f"{name}:{number}: cites {identifier}, which no row of the tables has"
            for cited in CITED_SECTIONS.finditer(line):
                known = sections.get(cited.group("name"), set())
                for section in SECTION_SEPARATOR.split(cited.group("sections")):
                    if section not in known:
                        yield f"{name}:{number}: cites section {section}, which {cited.group('name')}.md does not have"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--missing", action="store_true", help="print a row for each requirement without one")
    arguments = parser.parse_args(argv)
    tables = [load(specification) for specification in SPECIFICATIONS]
    result = check(tables, citing_files())
    if arguments.missing:
        print("\n".join(result.missing))
    for checked in tables:
        print(f"{checked.table_name}: {sum(1 for _ in checked.rows())} rows")
    print(f"application protocols: {len(result.untested)} rows without a test, {len(result.awaiting)} awaiting one")
    for line in result.awaiting:
        print(f"awaits: {line}")
    for line in result.untested:
        print(f"error: no test and no reason it is outside the tests: {line}", file=sys.stderr)
    for error in result.errors:
        print(f"error: {error}", file=sys.stderr)
    return 1 if result.errors or result.untested else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

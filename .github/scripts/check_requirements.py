#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks the table that ties every requirement of the message format and the interface to its tests.

tests/requirements.toml has one row for each requirement of the texts, in three kinds:

  * [[keyword]]: each sentence of docs/spec/format.md and docs/spec/api.md that holds a key word of
    BCP 14 in capitals (MUST, MUST NOT, SHALL, SHOULD, MAY and the others of their Section 1.1);
  * [[receiver_check]]: each sentence of Sections 3 to 13 of the format that says what a device
    discards, rejects or takes only under a condition, and each item of a list that such a
    sentence introduces, unless the sentence already has a [[keyword]] row;
  * [[transition]]: each row of the table of Appendix C.3 of the format, by its state and input
    cells.

Each row has a permanent identifier, the place of its requirement in the text and the tests that
check it. The program checks that:

  * every identifier is unique and has the prefix of its kind;
  * every row names a section that exists, and its phrase is in exactly one requirement of that
    section; every requirement of the texts has exactly one row, so a requirement that changes
    leaves its row behind and the check fails;
  * every row either names at least one test or says in `outside` why the tests cannot check it
    through the interface (include/cpb.h); a requirement on the application, on whoever defines a
    private-use suite, or a quotation of another document, has `outside`;
  * a row may instead say in `awaits` what its test still needs (a debt, not a limit of the
    interface): such a row names no test and no `outside`, and the program lists it;
  * a row that names tests may say in `not_reached` what of its requirement they do not reach, and
    why: a row without it claims that its tests cover the whole requirement;
  * every test a row names is `<path>::<function>`, a `#[test]` function of that file;
  * every `Requirement: <identifier>` that a file under tests/ or tools/ cites names a row; the files of
    tests/application-protocols/ cite the rows of tests/application-protocols.toml, which
    check_protocol_requirements.py checks;
  * every section that such a file cites as `api.md 5.2` or `format 6.1, 7.4` exists in that document.

  check_requirements.py            check the table
  check_requirements.py --missing  also print a row for each requirement that has none
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "tests" / "requirements.toml"
FORMAT = ROOT / "docs" / "spec" / "format.md"
API = ROOT / "docs" / "spec" / "api.md"
CITING_FOLDERS = ("tests", "tools")
# The tests of the application protocols cite the rows of their own table, tests/application-protocols.toml.
OTHER_TABLE_FOLDER = "tests/application-protocols/"
CITING_SUFFIXES = (".rs", ".py", ".sh", ".toml", ".json", ".md")

KEY_WORDS = re.compile(
    r"\b(MUST NOT|MUST|REQUIRED|SHALL NOT|SHALL|SHOULD NOT|SHOULD|NOT RECOMMENDED|RECOMMENDED|MAY|OPTIONAL)\b"
)
# The section that defines the key words holds them without stating a requirement.
KEY_WORD_DEFINITION = "1.1"
RECEIVER = re.compile(
    r"\b(?:discard\w*|malformed|reject\w*|only if|not take|does not accept|takes? nothing)\b", re.IGNORECASE
)
CHECK_LIST_INTRO = re.compile(r"\b(?:check\w*|only if|discard\w*)\b[^.]*:$", re.IGNORECASE)
# The sections of the format that state the rules of messages: from Message Framing to Limits.
FIRST_RULE_SECTION = 3
LAST_RULE_SECTION = 13
TRANSITIONS = "C.3"
TRANSITION_CELLS = 5

PREFIXES = {"keyword": ("F-", "A-"), "receiver_check": ("R-",), "transition": ("T-",)}
DOCUMENT_PREFIX = {"format": "F-", "api": "A-"}
FIELDS = {
    "keyword": ("id", "document", "section", "phrase", "party", "tests", "outside", "awaits", "not_reached"),
    "receiver_check": ("id", "section", "phrase", "tests", "outside", "awaits", "not_reached"),
    "transition": ("id", "state", "input", "tests", "outside", "awaits", "not_reached"),
}
PARTIES = ("core", "tool", "implementation", "application", "suite", "quotation")
OUTSIDE_PARTIES = ("application", "suite", "quotation")
TEST_NAME = re.compile(r"^(?P<path>[A-Za-z0-9_./-]+)::(?P<function>[A-Za-z_][A-Za-z0-9_]*)$")
# The lines of a Rust test function above its name: its own attribute, then any others.
TEST_ATTRIBUTES = r"^#\[test\]\n(?:#\[[^\n]*\]\n)*"
CITATION = re.compile(r"\bRequirement: ([A-Z]+-\d+)\b")
# The sections cited after the name of a document: "api.md 5.2, A.4", "format 11.3 to 11.5".
CITED_SECTIONS = re.compile(
    r"\b(?P<document>api\.md|format)`? (?:Appendix )?"
    r"(?P<sections>(?:[A-C]|\d+)(?:\.\d+)+(?:(?:, | and | to )(?:[A-C]|\d+)(?:\.\d+)+)*)\b"
)
CITED_DOCUMENTS = {"api.md": "api", "format": "format"}
SENTENCE_END = re.compile(r"(?<=[.])\s+(?=[A-Z`*\[])")
LIST_ITEM = re.compile(r"^(?:- |(\d+)\. )")
HEADING = re.compile(r"^#+ (.+)$")
SECTION_NUMBER = re.compile(r"^(?:Appendix )?([A-Z]|\d+)((?:\.\d+)*)\.? ")


@dataclass(frozen=True)
class Unit:
    """One sentence, list item or table row of a document, in its section."""

    section: str
    text: str
    list_item: bool = False
    intro: str = ""
    table_row: bool = False


def normalize_space(text: str) -> str:
    return " ".join(text.split())


def section_number(heading: str) -> str:
    """The number of a heading: "3.5" for "3.5. Reading a Message", "C.3" for "C.3. Transitions"."""
    match = SECTION_NUMBER.match(heading)
    if not match:
        return heading
    return match.group(1) + match.group(2)


def paragraph_units(section: str, lines: list[str], intro: str) -> Iterator[Unit]:
    text = normalize_space(" ".join(lines))
    item = LIST_ITEM.match(text)
    if item:
        text = text[item.end() :]
    for sentence in SENTENCE_END.split(text):
        yield Unit(section, sentence, list_item=bool(item), intro=intro if item else "")


def units(document: str) -> list[Unit]:
    """The sentences, list items and table rows of a document, each under its section number."""
    found: list[Unit] = []
    section, lines, in_code, intro = "", [], False, ""

    def flush() -> None:
        nonlocal intro
        if lines:
            produced = list(paragraph_units(section, lines, intro))
            found.extend(produced)
            if not produced[-1].list_item:
                intro = produced[-1].text
            lines.clear()

    for line in document.splitlines():
        if line.startswith("```"):
            flush()
            in_code = not in_code
            continue
        if in_code:
            continue
        heading = HEADING.match(line)
        if heading:
            flush()
            section, intro = section_number(heading.group(1)), ""
        elif not line.strip():
            flush()
        elif line.startswith("|"):
            flush()
            if not line.startswith("| ---"):
                found.append(Unit(section, normalize_space(line), table_row=True))
        else:
            if LIST_ITEM.match(line):
                flush()
            lines.append(line)
    flush()
    return found


def table_cells(row: str) -> list[str]:
    return [cell.strip() for cell in row.strip().strip("|").split("|")]


def keyword_units(document: str) -> list[Unit]:
    return [
        unit
        for unit in units(document)
        if KEY_WORDS.search(unit.text) and unit.section != KEY_WORD_DEFINITION and not unit.table_row
    ]


def in_rule_sections(section: str) -> bool:
    top = section.split(".")[0]
    return top.isdigit() and FIRST_RULE_SECTION <= int(top) <= LAST_RULE_SECTION


def receiver_check_units(document: str) -> list[Unit]:
    found = []
    for unit in units(document):
        if unit.table_row or not in_rule_sections(unit.section) or KEY_WORDS.search(unit.text):
            continue
        in_check_list = unit.list_item and CHECK_LIST_INTRO.search(unit.intro)
        if RECEIVER.search(unit.text) or in_check_list:
            found.append(unit)
    return found


def transition_rows(document: str) -> list[tuple[str, str]]:
    rows = []
    for unit in units(document):
        if unit.section == TRANSITIONS and unit.table_row:
            cells = table_cells(unit.text)
            if len(cells) == TRANSITION_CELLS and cells[0] != "State":
                rows.append((cells[0], cells[1]))
    return rows


@dataclass
class Sources:
    """The requirements of the texts, by kind."""

    keywords: dict[str, list[Unit]]
    receiver_checks: list[Unit]
    transitions: list[tuple[str, str]]
    sections: dict[str, set[str]]


def sections_of(document: str) -> set[str]:
    headings = (HEADING.match(line) for line in document.splitlines())
    return {section_number(heading.group(1)) for heading in headings if heading}


def load_sources(format_text: str, api_text: str) -> Sources:
    return Sources(
        keywords={"format": keyword_units(format_text), "api": keyword_units(api_text)},
        receiver_checks=receiver_check_units(format_text),
        transitions=transition_rows(format_text),
        sections={
            "format": sections_of(format_text),
            "api": sections_of(api_text),
        },
    )


def match_phrase(where: str, row: dict[str, Any], candidates: list[Unit], errors: list[str]) -> int | None:
    """The index of the one requirement of the row's section that holds the row's phrase."""
    section, phrase = str(row.get("section", "")), normalize_space(str(row.get("phrase", "")))
    if not phrase:
        errors.append(f"{where}: no phrase")
        return None
    hits = [index for index, unit in enumerate(candidates) if unit.section == section and phrase in unit.text]
    if len(hits) != 1:
        errors.append(f"{where}: {len(hits)} requirements of section {section} say: {phrase}")
        return None
    return hits[0]


def check_tests(where: str, row: dict[str, Any], files: dict[str, str], errors: list[str]) -> list[str]:
    """The errors of the tests and the reason a row names; the row's tests if they are right."""
    tests, outside = row.get("tests", []), row.get("outside", "")
    if not isinstance(tests, list) or not all(isinstance(test, str) for test in tests):
        errors.append(f"{where}: tests is not a list of names")
        return []
    if not isinstance(outside, str):
        errors.append(f"{where}: outside is not a text")
    for name in ("awaits", "not_reached"):
        if not isinstance(row.get(name, ""), str):
            errors.append(f"{where}: {name} is not a text")
    for test in tests:
        match = TEST_NAME.match(test)
        if not match:
            errors.append(f"{where}: the test {test!r} is not <path>::<function>")
            continue
        source = files.get(match.group("path"))
        if source is None:
            errors.append(f"{where}: the test {test} names a file that does not exist")
        elif not re.search(rf"{TEST_ATTRIBUTES}fn {match.group('function')}\b", source, re.MULTILINE):
            errors.append(f"{where}: {match.group('path')} defines no test {match.group('function')}")
    return tests


@dataclass
class Result:
    """The errors of the table, the rows without a test, and the requirements without a row."""

    errors: list[str]
    untested: list[str]
    missing: list[str]
    awaiting: list[str] = field(default_factory=list)


def check_row_shape(kind: str, where: str, row: dict[str, Any], seen: dict[str, str], errors: list[str]) -> None:
    identifier = str(row.get("id", ""))
    extra = set(row) - set(FIELDS[kind])
    errors.extend(f"{where}: unknown field {name}" for name in sorted(extra))
    if not re.fullmatch(r"[A-Z]+-\d+", identifier) or not identifier.startswith(PREFIXES[kind]):
        errors.append(f"{where}: the identifier {identifier!r} is not {' or '.join(PREFIXES[kind])}<number>")
    if identifier in seen:
        errors.append(f"{where}: the identifier {identifier} is also that of {seen[identifier]}")
    seen[identifier] = where


def check_coverage(where: str, row: dict[str, Any], files: dict[str, str], result: Result) -> None:
    tests = check_tests(where, row, files, result.errors)
    party = row.get("party", "core")
    if party in OUTSIDE_PARTIES and not row.get("outside"):
        result.errors.append(f"{where}: a requirement on the {party} says in no outside why no test checks it")
    if tests and row.get("outside"):
        result.errors.append(f"{where}: names tests and also says it is outside the tests")
    if row.get("not_reached") and not tests:
        result.errors.append(f"{where}: names no test and also says what its tests do not reach")
    awaits = row.get("awaits")
    if awaits and tests:
        result.errors.append(f"{where}: names tests and also says what its test awaits")
    if awaits and row.get("outside"):
        result.errors.append(f"{where}: says both that it is outside the tests and what its test awaits")
    if awaits and not tests and not row.get("outside"):
        result.awaiting.append(f"{row.get('id')}: {awaits}")
    elif not tests and not row.get("outside"):
        result.untested.append(f"{row.get('id')} ({where})")


def check_keywords(table: dict[str, Any], sources: Sources, files: dict[str, str], result: Result) -> set[str]:
    covered: set[str] = set()
    seen: dict[str, str] = {}
    for number, row in enumerate(table.get("keyword", []), 1):
        where = f"requirements.toml keyword row {number} ({row.get('id', '')})"
        check_row_shape("keyword", where, row, seen, result.errors)
        document = row.get("document")
        if document not in DOCUMENT_PREFIX:
            result.errors.append(f"{where}: the document {document!r} is none of {', '.join(DOCUMENT_PREFIX)}")
            continue
        if not str(row.get("id", "")).startswith(DOCUMENT_PREFIX[document]):
            result.errors.append(f"{where}: a row of {document} has the prefix {DOCUMENT_PREFIX[document]}")
        if row.get("party") not in PARTIES:
            result.errors.append(f"{where}: the party {row.get('party')!r} is none of {', '.join(PARTIES)}")
        candidates = sources.keywords[document]
        index = match_phrase(where, row, candidates, result.errors)
        if index is not None:
            key = f"{document}:{index}"
            if key in covered:
                result.errors.append(f"{where}: its requirement has a second row")
            covered.add(key)
        check_coverage(where, row, files, result)
    return covered


def check_receiver_checks(
    table: dict[str, Any], sources: Sources, files: dict[str, str], result: Result, seen: dict[str, str]
) -> set[int]:
    covered: set[int] = set()
    for number, row in enumerate(table.get("receiver_check", []), 1):
        where = f"requirements.toml receiver_check row {number} ({row.get('id', '')})"
        check_row_shape("receiver_check", where, row, seen, result.errors)
        index = match_phrase(where, row, sources.receiver_checks, result.errors)
        if index is not None:
            if index in covered:
                result.errors.append(f"{where}: its requirement has a second row")
            covered.add(index)
        check_coverage(where, row, files, result)
    return covered


def check_transitions(
    table: dict[str, Any], sources: Sources, files: dict[str, str], result: Result, seen: dict[str, str]
) -> set[tuple[str, str]]:
    covered: set[tuple[str, str]] = set()
    for number, row in enumerate(table.get("transition", []), 1):
        where = f"requirements.toml transition row {number} ({row.get('id', '')})"
        check_row_shape("transition", where, row, seen, result.errors)
        key = (normalize_space(str(row.get("state", ""))), normalize_space(str(row.get("input", ""))))
        if key not in sources.transitions:
            result.errors.append(f"{where}: Appendix C.3 has no row with the state {key[0]!r} and the input {key[1]!r}")
        elif key in covered:
            result.errors.append(f"{where}: its row of Appendix C.3 has a second row")
        covered.add(key)
        check_coverage(where, row, files, result)
    return covered


def toml_text(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def check(table: dict[str, Any], sources: Sources, files: dict[str, str], citations: dict[str, list[str]]) -> Result:
    result = Result(errors=[], untested=[], missing=[])
    unknown = set(table) - set(FIELDS)
    result.errors.extend(f"requirements.toml: unknown kind of row [[{kind}]]" for kind in sorted(unknown))
    covered_keywords = check_keywords(table, sources, files, result)
    seen = {str(row.get("id")): "a keyword row" for row in table.get("keyword", [])}
    covered_checks = check_receiver_checks(table, sources, files, result, seen)
    covered_transitions = check_transitions(table, sources, files, result, seen)
    for document, candidates in sources.keywords.items():
        for index, unit in enumerate(candidates):
            if f"{document}:{index}" not in covered_keywords:
                result.errors.append(f"requirements.toml: no keyword row for {document} {unit.section}: {unit.text}")
                result.missing.append(
                    f"[[keyword]]\nid = {toml_text(DOCUMENT_PREFIX[document])}\ndocument = {toml_text(document)}\n"
                    f'section = {toml_text(unit.section)}\nphrase = {toml_text(unit.text)}\nparty = "core"\n'
                    "tests = []\n"
                )
    for index, unit in enumerate(sources.receiver_checks):
        if index not in covered_checks:
            result.errors.append(f"requirements.toml: no receiver_check row for format {unit.section}: {unit.text}")
            result.missing.append(
                f'[[receiver_check]]\nid = "R-"\nsection = {toml_text(unit.section)}\n'
                f"phrase = {toml_text(unit.text)}\ntests = []\n"
            )
    for state, given in sources.transitions:
        if (state, given) not in covered_transitions:
            result.errors.append(f"requirements.toml: no transition row for C.3: {state} | {given}")
            result.missing.append(
                f'[[transition]]\nid = "T-"\nstate = {toml_text(state)}\ninput = {toml_text(given)}\ntests = []\n'
            )
    identifiers = {str(row.get("id")) for kind in FIELDS for row in table.get(kind, [])}
    for identifier, places in sorted(citations.items()):
        if identifier not in identifiers:
            result.errors.append(f"{', '.join(places)}: cites {identifier}, which no row of requirements.toml has")
    return result


def citing_files() -> dict[str, str]:
    files = {}
    for folder in CITING_FOLDERS:
        for path in sorted((ROOT / folder).rglob("*")):
            if path.is_file() and path.suffix in CITING_SUFFIXES and path != TABLE:
                files[path.relative_to(ROOT).as_posix()] = path.read_text(encoding="utf-8")
    return files


def citations_in(files: dict[str, str]) -> dict[str, list[str]]:
    """The places that cite each row of the table, but for the files that cite the rows of another one."""
    found: dict[str, list[str]] = {}
    for name, text in files.items():
        if name.startswith(OTHER_TABLE_FOLDER):
            continue
        for line_number, line in enumerate(text.splitlines(), 1):
            for identifier in CITATION.findall(line):
                found.setdefault(identifier, []).append(f"{name}:{line_number}")
    return found


def unknown_sections(files: dict[str, str], sections: dict[str, set[str]]) -> list[str]:
    """An error for each section that a file cites and its document does not have."""
    errors = []
    for name, text in files.items():
        for line_number, line in enumerate(text.splitlines(), 1):
            for cited in CITED_SECTIONS.finditer(line):
                document = cited.group("document")
                named = re.split(r", | and | to ", cited.group("sections"))
                errors.extend(
                    f"{name}:{line_number}: cites {document} {section}, a section it does not have"
                    for section in named
                    if section not in sections[CITED_DOCUMENTS[document]]
                )
    return errors


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--missing", action="store_true", help="print a row for each requirement without one")
    arguments = parser.parse_args(argv)
    with TABLE.open("rb") as handle:
        table = tomllib.load(handle)
    sources = load_sources(FORMAT.read_text(encoding="utf-8"), API.read_text(encoding="utf-8"))
    files = citing_files()
    result = check(table, sources, files, citations_in(files))
    result.errors.extend(unknown_sections(files, sources.sections))
    if arguments.missing:
        print("\n".join(result.missing))
    total = sum(len(table.get(kind, [])) for kind in FIELDS)
    print(f"requirements: {total} rows, {len(result.untested)} without a test, {len(result.awaiting)} awaiting one")
    for line in result.awaiting:
        print(f"awaits: {line}")
    for line in result.untested:
        print(f"error: no test and no reason it is outside the tests: {line}", file=sys.stderr)
    for error in result.errors:
        print(f"error: {error}", file=sys.stderr)
    return 1 if result.errors or result.untested else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks the table that ties every requirement of the message format and the interface to its tests.

tests/requirements.toml has one row for each requirement, in three kinds:

  * [[keyword]]: each statement of docs/spec/format-rules.toml and each sentence of docs/spec/api.md
    that holds a key word of BCP 14 in capitals (MUST, MUST NOT, SHALL, SHOULD, MAY and the others of
    their Section 1.1);
  * [[receiver_check]]: each other statement of docs/spec/format-rules.toml that has an identifier; it
    says what a device discards, rejects or takes only under a condition;
  * [[transition]]: each outcome of docs/spec/format-rules.toml, by its states and inputs.

Each row has a permanent identifier, the place of its requirement and the tests that check it. The
program checks that:

  * every identifier is unique and has the prefix of its kind;
  * every row of the format has the identifier of one statement or outcome of the rules, names the
    section of that statement and says its words; a section number in the row stands for the name that
    the rules give that section;
  * every row of the interface names a section that exists, and its phrase is in exactly one
    requirement of that section;
  * every requirement has exactly one row, so a requirement that changes leaves its row behind and the
    check fails;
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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import format_rules
from document_text import Unit, keyword_units, normalize_space, sections_of

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "tests" / "requirements.toml"
FORMAT = ROOT / "docs" / "spec" / "format.md"
API = ROOT / "docs" / "spec" / "api.md"
RULES = ROOT / "docs" / "spec" / "format-rules.toml"
CITING_FOLDERS = ("tests", "tools")
# The tests of the application protocols cite the rows of their own table, tests/application-protocols.toml.
OTHER_TABLE_FOLDER = "tests/application-protocols/"
CITING_SUFFIXES = (".rs", ".py", ".sh", ".toml", ".json", ".md")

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


@dataclass
class Sources:
    """The requirements of the format, by identifier, and those of the interface."""

    rules: dict[str, Unit]
    outcomes: dict[str, tuple[str, str]]
    topics: set[str]
    interface: list[Unit]
    sections: dict[str, set[str]]


def load_sources(rules: dict[str, Any], format_text: str, api_text: str) -> Sources:
    topics, states = rules["topics"], rules["states"]
    return Sources(
        rules={
            statement.entry["id"]: Unit(topics[statement.topic]["section"], statement.entry["says"])
            for statement in format_rules.statements(rules)
            if "id" in statement.entry
        },
        outcomes={
            outcome["id"]: (
                ", ".join(states[state]["name"] for state in outcome["states"]),
                ", ".join(f"`{given}`" for given in outcome["inputs"]),
            )
            for outcome in rules["outcomes"]
        },
        topics=set(topics),
        interface=keyword_units(api_text),
        sections={
            "format": sections_of(format_text),
            "api": sections_of(api_text),
        },
    )


def check_statement(where: str, row: dict[str, Any], sources: Sources, errors: list[str]) -> None:
    """The row of a requirement of the format says the words of the statement with its identifier."""
    identifier, phrase = str(row.get("id", "")), normalize_space(str(row.get("phrase", "")))
    statement = sources.rules.get(identifier)
    if statement is None:
        errors.append(f"{where}: format-rules.toml has no statement {identifier}")
        return
    if not phrase:
        errors.append(f"{where}: no phrase")
    elif format_rules.plain(phrase, sources.topics) not in format_rules.plain(statement.text, sources.topics):
        errors.append(f"{where}: {identifier} says other words: {statement.text}")
    if row.get("section") != statement.section:
        errors.append(f"{where}: {identifier} is of section {statement.section}, not {row.get('section')}")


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


def check_keywords(table: dict[str, Any], sources: Sources, files: dict[str, str], result: Result) -> set[int]:
    """Checks the rows of the key words; the requirements of the interface that have one."""
    covered: set[int] = set()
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
        if document == "format":
            check_statement(where, row, sources, result.errors)
        else:
            index = match_phrase(where, row, sources.interface, result.errors)
            if index in covered:
                result.errors.append(f"{where}: its requirement has a second row")
            if index is not None:
                covered.add(index)
        check_coverage(where, row, files, result)
    return covered


def check_receiver_checks(
    table: dict[str, Any], sources: Sources, files: dict[str, str], result: Result, seen: dict[str, str]
) -> None:
    for number, row in enumerate(table.get("receiver_check", []), 1):
        where = f"requirements.toml receiver_check row {number} ({row.get('id', '')})"
        check_row_shape("receiver_check", where, row, seen, result.errors)
        check_statement(where, row, sources, result.errors)
        check_coverage(where, row, files, result)


def check_transitions(
    table: dict[str, Any], sources: Sources, files: dict[str, str], result: Result, seen: dict[str, str]
) -> None:
    for number, row in enumerate(table.get("transition", []), 1):
        where = f"requirements.toml transition row {number} ({row.get('id', '')})"
        check_row_shape("transition", where, row, seen, result.errors)
        key = (normalize_space(str(row.get("state", ""))), normalize_space(str(row.get("input", ""))))
        outcome = sources.outcomes.get(str(row.get("id")))
        if outcome is None:
            result.errors.append(f"{where}: format-rules.toml has no outcome {row.get('id')}")
        elif key != outcome:
            result.errors.append(
                f"{where}: {row.get('id')} is of the state {outcome[0]!r} and the input {outcome[1]!r}"
            )
        check_coverage(where, row, files, result)


def toml_text(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def rows_without(table: dict[str, Any], sources: Sources, covered: set[int], result: Result) -> None:
    """An error, and a row to copy, for each requirement that has no row."""
    named = {str(row.get("id")) for kind in FIELDS for row in table.get(kind, [])}
    for identifier, unit in sources.rules.items():
        if identifier in named:
            continue
        kind = "keyword" if identifier.startswith(DOCUMENT_PREFIX["format"]) else "receiver_check"
        document, party = ('document = "format"\n', 'party = "core"\n') if kind == "keyword" else ("", "")
        result.errors.append(f"requirements.toml: no {kind} row for {identifier}: {unit.text}")
        result.missing.append(
            f"[[{kind}]]\nid = {toml_text(identifier)}\n{document}section = {toml_text(unit.section)}\n"
            f"phrase = {toml_text(unit.text)}\n{party}tests = []\n"
        )
    for index, unit in enumerate(sources.interface):
        if index not in covered:
            result.errors.append(f"requirements.toml: no keyword row for api {unit.section}: {unit.text}")
            result.missing.append(
                f'[[keyword]]\nid = "A-"\ndocument = "api"\nsection = {toml_text(unit.section)}\n'
                f'phrase = {toml_text(unit.text)}\nparty = "core"\ntests = []\n'
            )
    for identifier, (state, given) in sources.outcomes.items():
        if identifier not in named:
            result.errors.append(f"requirements.toml: no transition row for {identifier}: {state} | {given}")
            result.missing.append(
                f"[[transition]]\nid = {toml_text(identifier)}\nstate = {toml_text(state)}\n"
                f"input = {toml_text(given)}\ntests = []\n"
            )


def check(table: dict[str, Any], sources: Sources, files: dict[str, str], citations: dict[str, list[str]]) -> Result:
    result = Result(errors=[], untested=[], missing=[])
    unknown = set(table) - set(FIELDS)
    result.errors.extend(f"requirements.toml: unknown kind of row [[{kind}]]" for kind in sorted(unknown))
    covered = check_keywords(table, sources, files, result)
    seen = {str(row.get("id")): "a keyword row" for row in table.get("keyword", [])}
    check_receiver_checks(table, sources, files, result, seen)
    check_transitions(table, sources, files, result, seen)
    rows_without(table, sources, covered, result)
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
    rules = tomllib.loads(RULES.read_text(encoding="utf-8"))
    sources = load_sources(rules, FORMAT.read_text(encoding="utf-8"), API.read_text(encoding="utf-8"))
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

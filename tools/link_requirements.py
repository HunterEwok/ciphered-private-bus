# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
"""Writes into the requirement tables the tests that cite each row.

tests/requirements.toml holds the rows of the tests of tests/conformance/, and
tests/application-protocols.toml, tests/object-transfer.toml and tests/membership-request.toml those of
tests/application-protocols/.

A test of the bus names the rows it checks in its documentation, one `Requirement: <identifier>`
line each, in the doc comment of its function; a citation in the doc comment of a file would name
every test of that file, whatever each of them checks, and is an error. This program adds each test
to the `tests` list of every row it cites, so that the list and the citations cannot drift apart. It
never removes a test from a list: a row may also name a test that checks it through data, such as the
requirements a test vector names.

  python3 tools/link_requirements.py          add the citing tests to their rows
  python3 tools/link_requirements.py --check  fail if a row lacks a test that cites it
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Each table with the folder of the tests that cite its rows.
TABLES = {
    ROOT / "tests" / "requirements.toml": ROOT / "tests" / "conformance" / "tests",
    ROOT / "tests" / "application-protocols.toml": ROOT / "tests" / "application-protocols" / "tests",
    ROOT / "tests" / "object-transfer.toml": ROOT / "tests" / "application-protocols" / "tests",
    ROOT / "tests" / "membership-request.toml": ROOT / "tests" / "application-protocols" / "tests",
}

CITATION = re.compile(r"^\s*/// Requirement: ([A-Z]+-\d+)\s*$")
FILE_CITATION = re.compile(r"^\s*//! Requirement: ([A-Z]+-\d+)\s*$")
TEST_ATTRIBUTE = re.compile(r"^\s*#\[test\]\s*$")
FUNCTION = re.compile(r"^\s*(?:pub\s+)?fn\s+([a-z0-9_]+)\s*\(")
DOC_OR_ATTRIBUTE = re.compile(r"^\s*(///|#\[)")
ROW_IDENTIFIER = re.compile(r'^id = "([A-Z]+-\d+)"\s*$')
TESTS_LINE = re.compile(r"^tests = \[(.*)\]\s*$")
QUOTED = re.compile(r'"([^"]*)"')


def citations_of_file(path: Path) -> dict[str, set[str]]:
    """The tests of one file that cite each row in their doc comments."""
    lines = path.read_text(encoding="utf-8").splitlines()
    relative = path.relative_to(ROOT).as_posix()
    cited: dict[str, set[str]] = {}
    for index, line in enumerate(lines):
        function = FUNCTION.match(line)
        if not function:
            continue
        above: list[str] = []
        position = index - 1
        while position >= 0 and DOC_OR_ATTRIBUTE.match(lines[position]):
            above.append(lines[position])
            position -= 1
        if not any(TEST_ATTRIBUTE.match(item) for item in above):
            continue
        rows = {match.group(1) for item in above if (match := CITATION.match(item))}
        for row in rows:
            cited.setdefault(row, set()).add(f"{relative}::{function.group(1)}")
    return cited


def all_citations(folder: Path) -> dict[str, set[str]]:
    cited: dict[str, set[str]] = {}
    for path in sorted(folder.glob("*.rs")):
        for row, tests in citations_of_file(path).items():
            cited.setdefault(row, set()).update(tests)
    return cited


def file_citations(folder: Path) -> list[str]:
    """Each citation that stands in the doc comment of a file, which says of no test what it checks."""
    found = []
    for path in sorted(folder.glob("*.rs")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if match := FILE_CITATION.match(line):
                found.append(f"{path.relative_to(ROOT).as_posix()}:{number}: {match.group(1)}")
    return found


def linked(text: str, cited: dict[str, set[str]]) -> tuple[str, list[str]]:
    """The table with every citing test added to its row, and the rows that changed."""
    output: list[str] = []
    changed: list[str] = []
    row = ""
    for line in text.splitlines():
        identifier = ROW_IDENTIFIER.match(line)
        if identifier:
            row = identifier.group(1)
        written = line
        tests_line = TESTS_LINE.match(line)
        if tests_line and row in cited:
            present = QUOTED.findall(tests_line.group(1))
            wanted = sorted(set(present) | cited[row])
            if wanted != present:
                changed.append(row)
                written = "tests = [" + ", ".join(f'"{test}"' for test in wanted) + "]"
        output.append(written)
    return "\n".join(output) + "\n", changed


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="fail if a row lacks a test that cites it")
    arguments = parser.parse_args(argv)
    misplaced = [place for folder in TABLES.values() for place in file_citations(folder)]
    if misplaced:
        print("citations in the doc comment of a file, not of a test: " + ", ".join(misplaced))
        return 1
    unlinked = False
    for table, folder in TABLES.items():
        text = table.read_text(encoding="utf-8")
        result, changed = linked(text, all_citations(folder))
        name = table.relative_to(ROOT).as_posix()
        if arguments.check and changed:
            print(f"{name}: rows that lack a test citing them: {', '.join(changed)}")
            unlinked = True
        elif arguments.check:
            print(f"{name}: every citing test is in its row")
        else:
            if result != text:
                table.write_text(result, encoding="utf-8")
            print(f"{name}: rows changed: {len(changed)}")
    if unlinked:
        print("run python3 tools/link_requirements.py")
    return 1 if unlinked else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

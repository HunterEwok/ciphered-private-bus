#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks how many lines of each crate its tests reach.

It reads the reports that measure_coverage.sh writes and compares the covered lines of each crate with
the floor in .github/coverage-floors.toml. A file of tests is not counted: one that a pattern of paths-ignore in
the CodeQL configuration names, which check_test_layout.py keeps true, or one in the folder of
such a file. It fails when

- a crate is below its floor;
- a crate of crates/ has neither a floor nor a reason why it is not measured, has both, or is not in
  the reports though it has a floor;
- a floor is below LEAST_FLOOR, or names no crate;
- a report has a file outside crates/, or two reports have one file.

It prints a table of the crates and the files with the most lines that no test reaches. Given
--summary, it adds the same text to that file, such as the summary of a job of GitHub Actions.

Run: sh .github/scripts/measure_coverage.sh FOLDER
     python3 .github/scripts/check_coverage.py FOLDER/*.json [--summary FILE]
"""

from __future__ import annotations

import argparse
import json
import sys
import tomllib
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_test_layout

ROOT = Path(__file__).resolve().parents[2]
FLOORS = Path(".github") / "coverage-floors.toml"
FLOORS_TABLE = "least_lines_percent"
NOT_MEASURED_TABLE = "not_measured"
CRATES = check_test_layout.CRATES
# The statement coverage that the silver level of the OpenSSF Best Practices badge asks for.
LEAST_FLOOR = 80
WHOLE = 100
FILES_SHOWN = 15


class CoverageError(Exception):
    """A report or the file of floors cannot be read."""


@dataclass
class Lines:
    """Lines of code: all of them, and those a test reaches."""

    covered: int = 0
    count: int = 0

    @property
    def missed(self) -> int:
        return self.count - self.covered

    @property
    def percent(self) -> float:
        return WHOLE * self.covered / self.count if self.count else 0

    def reach(self, floor: int) -> bool:
        """Compares whole numbers, so that no rounding lets a crate pass."""
        return self.covered * WHOLE >= floor * self.count

    def add(self, other: Lines) -> None:
        self.covered += other.covered
        self.count += other.count


@dataclass
class Floors:
    """The file of floors: the least percent of each crate, and the crates not measured."""

    percents: dict[str, int] = field(default_factory=dict)
    not_measured: dict[str, str] = field(default_factory=dict)


def read_floors(root: Path) -> Floors:
    text = (root / FLOORS).read_text(encoding="utf-8")
    try:
        tables = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise CoverageError(f"{FLOORS}: {error}") from error
    unknown = set(tables) - {FLOORS_TABLE, NOT_MEASURED_TABLE}
    if unknown:
        raise CoverageError(f"{FLOORS}: unknown table {', '.join(sorted(unknown))}")
    floors = Floors(tables.get(FLOORS_TABLE, {}), tables.get(NOT_MEASURED_TABLE, {}))
    for crate, percent in floors.percents.items():
        if type(percent) is not int:
            raise CoverageError(f"{FLOORS}: the floor of {crate} is not a whole number")
    for crate, reason in floors.not_measured.items():
        if not isinstance(reason, str) or not reason.strip():
            raise CoverageError(f"{FLOORS}: {crate} is not measured, and no reason is given")
    return floors


def crates_of(root: Path) -> set[str]:
    return {manifest.parent.name for manifest in (root / CRATES).glob("*/Cargo.toml")}


def is_test_file(path: PurePosixPath, patterns: list[str]) -> bool:
    """Whether a pattern names the file, or the file whose modules the folder of this one holds."""
    names = [path.as_posix(), *(f"{folder}.rs" for folder in path.parents)]
    return any(check_test_layout.pattern_regex(pattern).match(name) for pattern in patterns for name in names)


def read_report(root: Path, report: Path) -> dict[PurePosixPath, Lines]:
    """The lines of every file of a report."""
    try:
        files = json.loads(report.read_text(encoding="utf-8"))["data"][0]["files"]
        measured = {
            Path(entry["filename"]): Lines(entry["summary"]["lines"]["covered"], entry["summary"]["lines"]["count"])
            for entry in files
        }
    except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
        raise CoverageError(f"{report} is not a report of cargo llvm-cov --json: {error!r}") from error
    lines = {}
    for path, of_file in measured.items():
        if not path.is_relative_to(root / CRATES):
            raise CoverageError(f"{report}: {path} is not under {root / CRATES}")
        lines[PurePosixPath(path.relative_to(root).as_posix())] = of_file
    return lines


def read_reports(root: Path, reports: list[Path]) -> dict[PurePosixPath, Lines]:
    """The lines of every file of the reports that is not a file of tests."""
    configuration = (root / check_test_layout.CONFIG).read_text(encoding="utf-8")
    patterns = check_test_layout.read_patterns(configuration)
    files: dict[PurePosixPath, Lines] = {}
    for report in reports:
        for path, lines in read_report(root, report).items():
            if path in files:
                raise CoverageError(f"{report}: another report has {path} too")
            files[path] = lines
    return {path: lines for path, lines in files.items() if not is_test_file(path, patterns)}


def lines_of_crates(files: dict[PurePosixPath, Lines]) -> dict[str, Lines]:
    crates: dict[str, Lines] = defaultdict(Lines)
    for path, lines in files.items():
        crates[path.parts[1]].add(lines)
    return dict(crates)


def errors_of_floors(floors: Floors, crates: set[str]) -> list[str]:
    """What is wrong in the file of floors itself, whatever the tests reach."""
    errors = [
        f"{FLOORS}: {crate} is no crate of {CRATES}/"
        for crate in sorted({*floors.percents, *floors.not_measured} - crates)
    ]
    errors += [
        f"{FLOORS}: the floor of {crate}, {percent} %, is below {LEAST_FLOOR} %"
        for crate, percent in floors.percents.items()
        if percent < LEAST_FLOOR
    ]
    for crate in sorted(crates):
        if crate in floors.percents and crate in floors.not_measured:
            errors.append(f"{FLOORS}: {crate} has a floor and is named as not measured")
        elif crate not in floors.percents and crate not in floors.not_measured:
            errors.append(f"{FLOORS}: {crate} has no floor, and no reason why it is not measured")
    return errors


def errors_of_lines(floors: Floors, lines: dict[str, Lines]) -> list[str]:
    errors = []
    for crate, floor in floors.percents.items():
        reached = lines.get(crate, Lines())
        if not reached.count:
            errors.append(f"{crate} has a floor, and the reports have no line of it")
        elif not reached.reach(floor):
            needed = -(-floor * reached.count // WHOLE) - reached.covered
            errors.append(
                f"{crate}: the tests reach {reached.covered} of {reached.count} lines, {reached.percent:.2f} %, "
                f"below its floor of {floor} %: {needed} lines more are needed"
            )
    return errors


def tables(floors: Floors, crates: dict[str, Lines], files: dict[PurePosixPath, Lines]) -> str:
    """The table of the crates and that of the files with the most lines no test reaches, in Markdown."""
    rows = ["| Crate | Lines reached | Lines | Percent | Floor |", "| --- | ---: | ---: | ---: | ---: |"]
    whole = Lines()
    for crate, lines in sorted(crates.items()):
        whole.add(lines)
        floor = floors.percents.get(crate, "none")
        rows.append(f"| {crate} | {lines.covered} | {lines.count} | {lines.percent:.2f} | {floor} |")
    rows.append(f"| all | {whole.covered} | {whole.count} | {whole.percent:.2f} | none |")
    rows += ["", "| File | Lines not reached | Lines | Percent |", "| --- | ---: | ---: | ---: |"]
    by_missed = sorted(files.items(), key=lambda entry: (-entry[1].missed, entry[0]))
    for path, lines in by_missed[:FILES_SHOWN]:
        rows.append(f"| {path} | {lines.missed} | {lines.count} | {lines.percent:.2f} |")
    return "\n".join([*rows, ""])


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", maxsplit=1)[0])
    parser.add_argument("reports", type=Path, nargs="+", help="reports of cargo llvm-cov --json")
    parser.add_argument("--summary", type=Path, help="a file to add the tables to")
    arguments = parser.parse_args(argv)
    try:
        floors = read_floors(root)
        files = read_reports(root, arguments.reports)
    except CoverageError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    crates = lines_of_crates(files)
    text = tables(floors, crates, files)
    print(text)
    if arguments.summary:
        with arguments.summary.open("a", encoding="utf-8") as summary:
            summary.write(text)
    errors = errors_of_floors(floors, crates_of(root)) + errors_of_lines(floors, crates)
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

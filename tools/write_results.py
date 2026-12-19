#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Writes the results file of one run of the conformance suite against one library.

The file says, for each check, the test, the requirement and the section of the text, what the
text expects and what the library did at the interface (a status, an event, a message), and the
seed that repeats the run. It never shows the source of a test: whoever reads it learns what the
library did, not how the test looks.

    python3 tools/write_results.py --commit COMMIT --output FILE.md
        [--build-info build-info.txt] [--build-failure TEXT] [--missing-functions FILE]
        [--results-log results.jsonl] [--test-output test-output.txt]

  --build-info         the file tools/build_core_library.sh wrote beside the library
  --build-failure      what tools/build_core_library.sh said when the build failed
  --missing-functions  the functions of include/cpb.h the library does not export, one a line
  --results-log        the lines the tests appended to the file named by CPB_RESULTS_LOG
  --test-output        what `cargo test` printed, for the tests that ended without a result line
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIREMENTS = ROOT / "tests" / "requirements.toml"
COMMIT_NAME_DIGITS = 40

OUTCOME_PASSED = "passed"
OUTCOME_FAILED = "failed"
OUTCOME_DEVIATION = "deviation"
OUTCOME_OPEN = "open"
OUTCOME_SKIPPED = "skipped"
# A step of a test that stopped because the library has not built the function it called (api.md
# 2.7): such tests are counted apart from the ones that failed for another reason.
NOT_BUILT_CALL = re.compile(r"(?P<function>cpb_\w+) returned CPB_STATUS_NOT_BUILT")
# The parties whose requirements the library must keep (tests/requirements.toml, `party`).
LIBRARY_PARTIES = frozenset({"core", "implementation"})
# How much of what a test printed goes into the file, at most, in characters.
REPORT_LIMIT = 4000

TEST_LINE = re.compile(r"^test (?P<name>\S+) \.\.\. (?P<status>ok|FAILED|ignored)")
RUNNING_LINE = re.compile(r"^\s+Running (?P<target>\S+)")
# The line with which a test program that ran to its end reports its tests.
PROGRAM_RESULT_LINE = re.compile(r"^test result: ")
FILTERED_OUT = re.compile(r"(?P<count>\d+) filtered out")
FAILURE_HEADER = re.compile(r"^---- (?P<name>\S+) stdout ----$")
FAILURE_END = re.compile(r"^(failures:|successes:)$")
# Lines of what a failed test printed that could show its source: the place of a panic, a file
# and line of a test, and the expression of a failed assertion. They never go into the file.
SOURCE_LINES = (
    re.compile(r"panicked at"),
    re.compile(r"\.rs:\d+"),
    re.compile(r"^\s*assertion"),
    re.compile(r"RUST_BACKTRACE"),
)


@dataclass
class TestRun:
    """What `cargo test` printed: each test with its status, and what each failed test reported."""

    statuses: dict[str, str] = field(default_factory=dict)
    reports: dict[str, str] = field(default_factory=dict)
    # Test programs that started, and those that reported their tests at their end.
    programs: list[str] = field(default_factory=list)
    ended: set[str] = field(default_factory=set)
    # Tests the name filter of the run left out, summed over the test programs.
    filtered_out: int = 0


def parse_test_output(text: str) -> TestRun:
    """The tests of each test program, named `<program>::<test>`, with their status and reports."""
    run = TestRun()
    program = ""
    failing: str | None = None
    report: list[str] = []
    for line in text.splitlines():
        running = RUNNING_LINE.match(line)
        if running:
            program = running.group("target")
            run.programs.append(program)
            continue
        if PROGRAM_RESULT_LINE.match(line):
            run.ended.add(program)
            left_out = FILTERED_OUT.search(line)
            if left_out:
                run.filtered_out += int(left_out.group("count"))
            continue
        header = FAILURE_HEADER.match(line)
        if header:
            if failing:
                run.reports[failing] = "\n".join(report).strip()
            failing, report = f"{program}::{header.group('name')}", []
            continue
        if failing and FAILURE_END.match(line):
            run.reports[failing] = "\n".join(report).strip()
            failing = None
            continue
        if failing:
            report.append(line)
            continue
        test = TEST_LINE.match(line)
        if test:
            run.statuses[f"{program}::{test.group('name')}"] = test.group("status")
    if failing:
        run.reports[failing] = "\n".join(report).strip()
    return run


def without_source(report: str) -> str:
    """What a failed test printed, without the lines that could show the source of the test."""
    kept = [line for line in report.splitlines() if not any(pattern.search(line) for pattern in SOURCE_LINES)]
    return "\n".join(kept).strip()


def read_results(path: Path | None) -> list[dict[str, object]]:
    if path is None or not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def cell(text: object) -> str:
    """Text for one cell of a Markdown table."""
    return str(text).replace("\\", "\\\\").replace("|", "\\|").replace("\n", "<br>")


def table(header: list[str], rows: list[list[object]]) -> list[str]:
    if not rows:
        return ["None.", ""]
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines.extend("| " + " | ".join(cell(value) for value in row) + " |" for row in rows)
    return [*lines, ""]


def short_test_name(test: str) -> str:
    """The name of a test within its program: what follows the last `::`."""
    return test.rsplit("::", 1)[-1]


def check_rows(results: list[dict[str, object]], outcome: str) -> list[list[object]]:
    return [
        [
            result["test"],
            ", ".join(map(str, result["requirements"])) or "-",  # type: ignore[call-overload]
            result["section"],
            result["expected"],
            result["observed"],
            result["seed"],
        ]
        for result in results
        if result["outcome"] == outcome
    ]


def passed_counts(results: list[dict[str, object]]) -> list[list[object]]:
    """Each test with the number of its checks that passed: one test can make thousands."""
    counts = Counter(str(result["test"]) for result in results if result["outcome"] == OUTCOME_PASSED)
    return [[test, count] for test, count in sorted(counts.items())]


def outside_rows() -> list[list[object]]:
    """Requirements on the library that no test can check through the interface, and why."""
    rows = []
    with REQUIREMENTS.open("rb") as handle:
        requirements = tomllib.load(handle)
    for kind_rows in requirements.values():
        for row in kind_rows:
            party = row.get("party", "core")
            if row.get("outside") and party in LIBRARY_PARTIES:
                place = f"{row.get('document', 'format')} {row.get('section', row.get('state', ''))}"
                rows.append([row["id"], place, row["outside"]])
    return rows


@dataclass
class TestGroups:
    """The tests of a run in the groups the results file counts apart."""

    passed: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    not_built: dict[str, str] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)
    not_run: list[str] = field(default_factory=list)


def group_tests(statuses: dict[str, str], results: list[dict[str, object]]) -> TestGroups:
    """Each test in one group: a failed test whose first failed check is a call that gave
    CPB_STATUS_NOT_BUILT stopped there, with that function; a test that passed with only skipped
    checks was skipped."""
    first_failure: dict[str, str] = {}
    outcomes: dict[str, set[str]] = {}
    for result in results:
        name = short_test_name(str(result["test"]))
        outcomes.setdefault(name, set()).add(str(result["outcome"]))
        if result["outcome"] == OUTCOME_FAILED:
            first_failure.setdefault(name, str(result["observed"]))
    groups = TestGroups()
    for test, status in sorted(statuses.items()):
        name = short_test_name(test)
        if status == "ignored":
            groups.not_run.append(test)
        elif status == "FAILED":
            call = NOT_BUILT_CALL.search(first_failure.get(name, ""))
            if call:
                groups.not_built[name] = call.group("function")
            else:
                groups.failed.append(test)
        elif outcomes.get(name) == {OUTCOME_SKIPPED}:
            groups.skipped.append(test)
        else:
            groups.passed.append(test)
    return groups


def summary(groups: TestGroups, results: list[dict[str, object]]) -> list[str]:
    checks = Counter(str(result["outcome"]) for result in results)
    total = len(groups.passed) + len(groups.failed) + len(groups.not_built) + len(groups.skipped) + len(groups.not_run)
    test_line = (
        f"- Tests: {total}: {len(groups.passed)} passed, {len(groups.failed)} failed for another reason, "
        f"{len(groups.not_built)} stopped on CPB_STATUS_NOT_BUILT, {len(groups.skipped)} skipped, "
        f"{len(groups.not_run)} not run."
    )
    check_line = (
        f"- Checks: {len(results)}: {checks[OUTCOME_PASSED]} passed, {checks[OUTCOME_FAILED]} failed, "
        f"{checks[OUTCOME_DEVIATION]} deviations from a SHOULD, {checks[OUTCOME_OPEN]} open, "
        f"{checks[OUTCOME_SKIPPED]} skipped."
    )
    return [test_line, check_line, ""]


def not_built_rows(groups: TestGroups, results: list[dict[str, object]]) -> list[list[object]]:
    """Each test that stopped on CPB_STATUS_NOT_BUILT, with the function and the section."""
    sections = {}
    for result in results:
        name = short_test_name(str(result["test"]))
        if result["outcome"] == OUTCOME_FAILED and name in groups.not_built:
            sections.setdefault(name, (str(result["test"]), str(result["section"])))
    return [[*sections.get(name, (name, "-")), function] for name, function in sorted(groups.not_built.items())]


def skipped_rows(results: list[dict[str, object]]) -> list[list[object]]:
    return [
        [result["test"], result["section"], result["expected"], result["observed"]]
        for result in results
        if result["outcome"] == OUTCOME_SKIPPED
    ]


def unreported_failures(run: TestRun, results: list[dict[str, object]]) -> list[list[object]]:
    """Failed tests that wrote no failed check: they stopped before one, for example on a call
    that broke a rule of the interface."""
    reported = {short_test_name(str(result["test"])) for result in results if result["outcome"] == OUTCOME_FAILED}
    rows = []
    for test, status in sorted(run.statuses.items()):
        if status == "FAILED" and short_test_name(test) not in reported:
            report = without_source(run.reports.get(test, ""))
            rows.append([test, report[:REPORT_LIMIT] or "-"])
    return rows


def write(arguments: argparse.Namespace) -> str:
    lines = [f"# Conformance Results: Commit {arguments.commit}", ""]
    if arguments.build_info and arguments.build_info.exists():
        lines += ["## Library", "", "```text", arguments.build_info.read_text(encoding="utf-8").strip(), "```", ""]
    if arguments.build_failure:
        lines += ["## Library", "", "The library was not built, so no test ran:", "", "```text"]
        lines += [arguments.build_failure.strip(), "```", ""]
        return "\n".join(lines)
    missing = []
    if arguments.missing_functions and arguments.missing_functions.exists():
        missing = arguments.missing_functions.read_text(encoding="utf-8").split()
    if missing:
        lines += ["## Functions the Library Does Not Export", ""]
        lines += [f"- `{name}`" for name in missing]
        lines += ["", "Without them the tests cannot be linked, so no test ran.", ""]
        return "\n".join(lines)
    results = read_results(arguments.results_log)
    run = parse_test_output(arguments.test_output.read_text(encoding="utf-8")) if arguments.test_output else TestRun()
    check_header = ["Test", "Requirements", "Section", "Expected", "Observed", "Seed"]
    groups = group_tests(run.statuses, results)
    failures = [
        row for row in check_rows(results, OUTCOME_FAILED) if short_test_name(str(row[0])) not in groups.not_built
    ]
    unended = [program for program in run.programs if program not in run.ended]
    lines += ["## Summary", "", *summary(groups, results)[:-1], *run_filter(arguments.test_filter, run)]
    lines += run_status(arguments.exit_status, unended)
    lines += ["## Failures", "", *table(check_header, failures)]
    lines += ["## Test Programs That Ended without Reporting Their Tests", ""]
    lines += table(["Test program"], [[program] for program in unended])
    lines += ["## Tests That Stopped without a Result", ""]
    lines += table(["Test", "What it reported"], unreported_failures(run, results))
    lines += ["## Stopped on CPB_STATUS_NOT_BUILT", ""]
    lines += table(["Test", "Section", "First function that gave it"], not_built_rows(groups, results))
    lines += ["## Skipped: the Build Leaves Out What They Need", ""]
    lines += table(["Test", "Section", "Needs", "Reason"], skipped_rows(results))
    lines += ["## Deviations from a SHOULD", "", *table(check_header, check_rows(results, OUTCOME_DEVIATION))]
    lines += ["## Open: the Text Does Not Settle the Reading Yet", ""]
    lines += table(check_header, check_rows(results, OUTCOME_OPEN))
    lines += ["## Passed Checks", ""]
    lines += table(["Test", "Checks passed"], passed_counts(results))
    lines += ["## Not Checked through the Interface", ""]
    lines += table(["Requirement", "Place", "Why"], outside_rows())
    return "\n".join(lines).rstrip() + "\n"


def run_filter(test_filter: str | None, run: TestRun) -> list[str]:
    """The name filter of the run and how many tests it left out: a run of part of the suite says
    so, so that it cannot read as a run of all of it. Tests left out without a filter are the long
    tests a run leaves out unless asked."""
    if test_filter:
        return [f"- Only tests whose names contain `{test_filter}` ran; tests not run: {run.filtered_out}."]
    if run.filtered_out:
        return [f"- Tests not run (the long tests, left out unless asked): {run.filtered_out}."]
    return []


def run_status(exit_status: int | None, unended: list[str]) -> list[str]:
    """The exit status of `cargo test` and the test programs that ended without reporting their
    tests, such as one whose process crashed: a run with either cannot read as clean."""
    if exit_status is None:
        return [""]
    lines = [f"- Exit status of the test run: {exit_status}."]
    if unended:
        lines.append(f"- Test programs that ended without reporting their tests: {len(unended)}.")
    return [*lines, ""]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--build-info", type=Path)
    parser.add_argument("--build-failure")
    parser.add_argument("--missing-functions", type=Path)
    parser.add_argument("--results-log", type=Path)
    parser.add_argument("--test-output", type=Path)
    parser.add_argument("--exit-status", type=int)
    parser.add_argument("--test-filter")
    arguments = parser.parse_args(argv)
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(write(arguments), encoding="utf-8")
    print(f"wrote {arguments.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

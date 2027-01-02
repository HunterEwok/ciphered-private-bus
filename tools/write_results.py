#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Writes the results file of one run of the conformance suite against one library.

The file says, for each check, the test, the requirement and the section of the text, what the
text expects and what the library did at the interface (a status, an event, a message), and the
seed that repeats the run. It never shows the source of a test: whoever reads it learns what the
library did, not how the test looks.

    python3 tools/write_results.py --commit COMMIT --output FILE.md
        [--suite core] [--build-info build-info.txt] [--build-failure TEXT] [--missing-functions FILE]
        [--build-features NUMBER] [--results-log results.jsonl] [--test-output test-output.txt]

  --suite              core, or application-protocols for the tests of that header
  --build-info         the file tools/build_core_library.sh wrote beside the library
  --build-failure      what tools/build_core_library.sh said when the build failed
  --missing-functions  the functions of include/cpb.h the library does not export, one a line
  --build-features     what cpb_build_features of the library returns: the parts it was built with
  --results-log        the lines the tests appended to the file named by CPB_RESULTS_LOG
  --test-output        what tools/run_tests.py printed, for the tests that ended without a result line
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
# The tables of the requirements of each suite, each with the document a row is of unless it names one.
CORE_SUITE = "core"
REQUIREMENTS = {
    CORE_SUITE: ((ROOT / "tests" / "requirements.toml", "format"),),
    "application-protocols": tuple(
        (ROOT / "tests" / f"{name}.toml", f"{name}.md")
        for name in ("application-protocols", "object-transfer", "membership-request")
    ),
}
INTERFACE = ROOT / "docs" / "spec" / "api.toml"
COMMIT_NAME_DIGITS = 40

OUTCOME_PASSED = "passed"
# The status a test program prints for a test that passed.
STATUS_PASSED = "ok"
OUTCOME_FAILED = "failed"
OUTCOME_DEVIATION = "deviation"
OUTCOME_OPEN = "open"
OUTCOME_SKIPPED = "skipped"
# A step of a test that stopped because the build leaves out the part of the function it called
# (api.md 2.7): such tests are counted apart from the ones that failed for another reason.
NOT_BUILT_CALL = re.compile(r"(?P<function>cpb_\w+) returned CPB_STATUS_NOT_BUILT")
# The parts a build may leave out, by the value of cpb_build_feature in the interface.
BUILD_FEATURES = "cpb_build_feature"
FEATURE_HOST = "CPB_BUILD_FEATURE_HOST"
FEATURE_KEY_IN_LIBRARY = "CPB_BUILD_FEATURE_KEY_IN_LIBRARY"
# The functions of each part (api.md 7 and 8); those of a draft share the start of their name.
DRAFT_FUNCTIONS = "cpb_core_draft_"
FUNCTIONS_OF_A_PART = {
    "cpb_core_create_group": FEATURE_HOST,
    "cpb_core_take_group_copy": FEATURE_HOST,
    "cpb_core_get_admission_request": FEATURE_HOST,
    "cpb_core_drop_admission_request": FEATURE_HOST,
    "cpb_core_approve_draft": FEATURE_HOST,
    "cpb_core_update_owner_key": FEATURE_HOST,
    "cpb_core_sign_group_closure": FEATURE_HOST,
    "cpb_core_suspend_member": FEATURE_HOST,
    "cpb_core_cancel_suspension": FEATURE_HOST,
    "cpb_core_certify_group_state": FEATURE_HOST,
    "cpb_core_issue_bootstrapping_code": FEATURE_HOST,
    "cpb_core_accept_bootstrapping_code": FEATURE_HOST,
    "cpb_core_revoke_bootstrapping_code": FEATURE_HOST,
    "cpb_core_set_code_note": FEATURE_HOST,
    "cpb_core_enter_short_code": FEATURE_HOST,
    "cpb_core_generate_device_key": FEATURE_KEY_IN_LIBRARY,
    "cpb_make_owner_key_pair": FEATURE_KEY_IN_LIBRARY,
    "cpb_sign_with_owner_key": FEATURE_KEY_IN_LIBRARY,
}
# The parties whose requirements the library must keep (tests/requirements.toml, `party`).
LIBRARY_PARTIES = frozenset({"core", "implementation"})
# How much of what a test printed goes into the file, at most, in characters.
REPORT_LIMIT = 4000

TEST_LINE = re.compile(r"^test (?P<name>\S+) \.\.\. (?P<status>ok|FAILED|ignored)")
# The line before the tests of each test program: a file of tests, the unit tests of a crate with
# the program that holds them, or the examples in the documentation of a crate.
RUNNING_LINE = re.compile(
    r"^\s+(?:Running (?P<target>\S+) \(|Running (?P<unit>unittests \S+ \(\S+\))|(?P<examples>Doc-tests \S+))",
)
# The line with which a test program that ran to its end reports its tests.
PROGRAM_RESULT_LINE = re.compile(r"^test result: ")
# The line with which tools/run_tests.py says how many tests it did not run.
LEFT_OUT = re.compile(r"^tests left out: (?P<count>\d+)$")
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
    """What tools/run_tests.py printed: each test with its status, and what each failed test reported."""

    statuses: dict[str, str] = field(default_factory=dict)
    reports: dict[str, str] = field(default_factory=dict)
    # Test programs that started and have not reported their tests at their end.
    unended: list[str] = field(default_factory=list)
    # Tests the run left out: those another name filter would run, and the long ones unless asked.
    left_out: int = 0

    def add_report(self, test: str, report: list[str]) -> None:
        """Adds what a failed test printed to what it printed for another cipher suite, if it did."""
        earlier = [self.reports[test]] if test in self.reports else []
        self.reports[test] = "\n".join([*earlier, "\n".join(report).strip()])


def parse_test_output(text: str) -> TestRun:
    """The tests of each test program, named `<program>::<test>`, with their status and reports."""
    run = TestRun()
    program = ""
    failing: str | None = None
    report: list[str] = []
    for line in text.splitlines():
        running = RUNNING_LINE.match(line)
        if running:
            program = running.group("target") or running.group("unit") or running.group("examples")
            run.unended.append(program)
            continue
        if PROGRAM_RESULT_LINE.match(line):
            # What a program printed stands in one piece: the line is of the one that started last.
            if run.unended and run.unended[-1] == program:
                run.unended.pop()
            continue
        left_out = LEFT_OUT.match(line)
        if left_out:
            run.left_out = int(left_out.group("count"))
            continue
        header = FAILURE_HEADER.match(line)
        if header:
            if failing:
                run.add_report(failing, report)
            failing, report = f"{program}::{header.group('name')}", []
            continue
        if failing and FAILURE_END.match(line):
            run.add_report(failing, report)
            failing = None
            continue
        if failing:
            report.append(line)
            continue
        test = TEST_LINE.match(line)
        if test:
            # A test that ran once for each cipher suite passed only if it passed for each.
            name, status = f"{program}::{test.group('name')}", test.group("status")
            if run.statuses.get(name, STATUS_PASSED) == STATUS_PASSED:
                run.statuses[name] = status
    if failing:
        run.add_report(failing, report)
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


def file_and_test(test: str) -> tuple[str, str]:
    """The file of a test, without its folder, and its name: Cargo names the file from the crate,
    a result line from the repository."""
    place, _, name = test.partition("::")
    return Path(place).name, name.rsplit("::", 1)[-1]


def functions_left_out(features: int | None) -> frozenset[str]:
    """The functions of the parts the build leaves out, which alone may return
    CPB_STATUS_NOT_BUILT (api.md 2.7); none when it is not known what the build has."""
    if features is None:
        return frozenset()
    with INTERFACE.open("rb") as handle:
        interface = tomllib.load(handle)
    values = next(enum["values"] for enum in interface["enum"] if enum["name"] == BUILD_FEATURES)
    absent = {value["name"] for value in values if not features & value["value"]}
    names = (function["name"] for function in interface["function"])
    draft = {name: FEATURE_HOST for name in names if name.startswith(DRAFT_FUNCTIONS)}
    return frozenset(name for name, part in {**FUNCTIONS_OF_A_PART, **draft}.items() if part in absent)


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


def rows_that_say(suite: str, field: str) -> list[list[object]]:
    """Requirements on the library whose row in the table of the suite says something in `field`, and
    what: `outside` of those no test can check through the interface, `not_reached` of the part their
    tests do not reach."""
    rows = []
    for path, document in REQUIREMENTS[suite]:
        with path.open("rb") as handle:
            requirements = tomllib.load(handle)
        for row in (row for kind_rows in requirements.values() for row in kind_rows):
            if row.get(field) and row.get("party", "core") in LIBRARY_PARTIES:
                place = f"{row.get('document', document)} {row.get('section', row.get('state', ''))}"
                rows.append([row["id"], place, row[field]])
    return rows


@dataclass
class TestGroups:
    """The tests of a run in the groups the results file counts apart. `not_built` has the functions
    of the parts the build leaves out; `undeclared` those that gave CPB_STATUS_NOT_BUILT although
    cpb_build_features does not say that the build leaves them out."""

    passed: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    not_built: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    undeclared: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)
    not_run: list[str] = field(default_factory=list)


def functions_not_built(failures: list[str]) -> list[str]:
    """The functions that returned CPB_STATUS_NOT_BUILT to a test, if each of its failed checks says
    that of a function; none if it failed anything else."""
    calls = [NOT_BUILT_CALL.search(failure) for failure in failures]
    functions = {call.group("function") for call in calls if call}
    return sorted(functions) if all(calls) else []


def group_tests(
    statuses: dict[str, str],
    results: list[dict[str, object]],
    left_out: frozenset[str] = frozenset(),
) -> TestGroups:
    """Each test in one group: a failed test whose every failed check is a call that gave
    CPB_STATUS_NOT_BUILT stopped there, for functions of a part the build leaves out or for others;
    a test that passed with only skipped checks was skipped; a test with a failed check failed,
    whatever the test program says of it."""
    failures: dict[tuple[str, str], list[str]] = {}
    outcomes: dict[tuple[str, str], set[str]] = {}
    for result in results:
        key = file_and_test(str(result["test"]))
        outcomes.setdefault(key, set()).add(str(result["outcome"]))
        if result["outcome"] == OUTCOME_FAILED:
            failures.setdefault(key, []).append(str(result["observed"]))
    groups = TestGroups()
    for test, status in sorted(statuses.items()):
        key = file_and_test(test)
        failed = failures.get(key, [])
        if status == "ignored":
            groups.not_run.append(test)
        elif status == "FAILED" and (functions := functions_not_built(failed)):
            group = groups.not_built if left_out.issuperset(functions) else groups.undeclared
            group[key] = functions
        elif status == "FAILED" or failed:
            groups.failed.append(test)
        elif outcomes.get(key) == {OUTCOME_SKIPPED}:
            groups.skipped.append(test)
        else:
            groups.passed.append(test)
    return groups


def summary(groups: TestGroups, results: list[dict[str, object]]) -> list[str]:
    checks = Counter(str(result["outcome"]) for result in results)
    counted = (groups.passed, groups.failed, groups.not_built, groups.undeclared, groups.skipped, groups.not_run)
    total = sum(len(group) for group in counted)
    test_line = (
        f"- Tests: {total}: {len(groups.passed)} passed, {len(groups.failed)} failed for another reason, "
        f"{len(groups.not_built)} stopped on CPB_STATUS_NOT_BUILT of a part left out, "
        f"{len(groups.undeclared)} on CPB_STATUS_NOT_BUILT of a function that cpb_build_features does not say "
        f"is left out, {len(groups.skipped)} skipped, "
        f"{len(groups.not_run)} not run."
    )
    check_line = (
        f"- Checks: {len(results)}: {checks[OUTCOME_PASSED]} passed, {checks[OUTCOME_FAILED]} failed, "
        f"{checks[OUTCOME_DEVIATION]} deviations from a SHOULD, {checks[OUTCOME_OPEN]} open, "
        f"{checks[OUTCOME_SKIPPED]} skipped."
    )
    return [test_line, check_line, ""]


def not_built_rows(stopped: dict[tuple[str, str], list[str]], results: list[dict[str, object]]) -> list[list[object]]:
    """Each of the tests that stopped on CPB_STATUS_NOT_BUILT once, with the section of its first
    failed check and the functions."""
    rows: dict[tuple[str, str], list[object]] = {}
    for result in results:
        key = file_and_test(str(result["test"]))
        if result["outcome"] == OUTCOME_FAILED and key in stopped:
            rows.setdefault(key, [result["test"], result["section"], ", ".join(stopped[key])])
    return sorted(rows.values(), key=lambda row: str(row[0]))


def skipped_rows(results: list[dict[str, object]]) -> list[list[object]]:
    return [
        [result["test"], result["section"], result["expected"], result["observed"]]
        for result in results
        if result["outcome"] == OUTCOME_SKIPPED
    ]


def unreported_failures(run: TestRun, results: list[dict[str, object]]) -> list[list[object]]:
    """Failed tests that wrote no failed check: they stopped before one, for example on a call
    that broke a rule of the interface."""
    reported = {file_and_test(str(result["test"])) for result in results if result["outcome"] == OUTCOME_FAILED}
    rows = []
    for test, status in sorted(run.statuses.items()):
        if status == "FAILED" and file_and_test(test) not in reported:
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
    groups = group_tests(run.statuses, results, functions_left_out(arguments.build_features))
    stopped = {**groups.not_built, **groups.undeclared}
    failures = [row for row in check_rows(results, OUTCOME_FAILED) if file_and_test(str(row[0])) not in stopped]
    lines += ["## Summary", "", *summary(groups, results)[:-1], *run_filter(arguments.test_filter, run)]
    lines += run_status(arguments.exit_status, run.unended)
    lines += ["## Failures", "", *table(check_header, failures)]
    lines += ["## Test Programs That Ended without Reporting Their Tests", ""]
    lines += table(["Test program"], [[program] for program in run.unended])
    lines += ["## Tests That Stopped without a Result", ""]
    lines += table(["Test", "What it reported"], unreported_failures(run, results))
    stopped_header = ["Test", "Section", "Functions that gave it"]
    lines += ["## Stopped on CPB_STATUS_NOT_BUILT of a Part Left Out", ""]
    lines += table(stopped_header, not_built_rows(groups.not_built, results))
    lines += ["## Stopped on CPB_STATUS_NOT_BUILT That cpb_build_features Does Not Declare", ""]
    lines += table(stopped_header, not_built_rows(groups.undeclared, results))
    lines += ["## Skipped: the Build Leaves Out What They Need", ""]
    lines += table(["Test", "Section", "Needs", "Reason"], skipped_rows(results))
    lines += ["## Deviations from a SHOULD", "", *table(check_header, check_rows(results, OUTCOME_DEVIATION))]
    lines += ["## Open: the Text Does Not Settle the Reading Yet", ""]
    lines += table(check_header, check_rows(results, OUTCOME_OPEN))
    lines += ["## Passed Checks", ""]
    lines += table(["Test", "Checks passed"], passed_counts(results))
    lines += ["## Not Checked through the Interface", ""]
    lines += table(["Requirement", "Place", "Why"], rows_that_say(arguments.suite, "outside"))
    lines += ["## Checked Only in Part", ""]
    not_reached = rows_that_say(arguments.suite, "not_reached")
    lines += table(["Requirement", "Place", "What the tests do not reach"], not_reached)
    return "\n".join(lines).rstrip() + "\n"


def run_filter(test_filter: str | None, run: TestRun) -> list[str]:
    """The name filter of the run and how many tests it left out: a run of part of the suite says
    so, so that it cannot read as a run of all of it. Tests left out without a filter are the long
    tests a run leaves out unless asked."""
    if test_filter:
        return [f"- Only tests whose names contain `{test_filter}` ran; tests not run: {run.left_out}."]
    if run.left_out:
        return [f"- Tests not run (the long tests, left out unless asked): {run.left_out}."]
    return []


def run_status(exit_status: int | None, unended: list[str]) -> list[str]:
    """The exit status of the tests and the test programs that ended without reporting their
    tests, such as one whose process crashed: a run with either cannot read as clean."""
    if exit_status is None:
        return [""]
    lines = [f"- Exit status of the test run: {exit_status}."]
    if unended:
        lines.append(f"- Test programs that ended without reporting their tests: {len(unended)}.")
    return [*lines, ""]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--suite", choices=sorted(REQUIREMENTS), default=CORE_SUITE)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--build-info", type=Path)
    parser.add_argument("--build-failure")
    parser.add_argument("--build-features", type=int)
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

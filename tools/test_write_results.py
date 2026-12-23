# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of tools/write_results.py."""

from __future__ import annotations

import json
import tempfile
import tomllib
import unittest
from pathlib import Path

import write_results

TEST_OUTPUT = """\
     Running tests/start.rs (target/debug/deps/start-0123)

running 3 tests
test passes ... ok
test stops_early ... FAILED
test checks_and_fails ... FAILED
test panics ... FAILED

failures:

---- stops_early stdout ----
Error: cpb_core_poll_event: the library broke a rule of the interface
seed 7

---- panics stdout ----

thread 'panics' (4242) panicked at tests/conformance/tests/start.rs:40:5:
assertion failed: world.devices.is_empty() && secret_expression
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
cpb_core_poll_store: a part out of order

---- checks_and_fails stdout ----
Error: expected one thing

failures:
    stops_early
    checks_and_fails

test result: FAILED. 1 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out
"""

FAILED_CHECK = {
    "test": "tests/conformance/tests/start.rs::checks_and_fails",
    "requirements": ["F-036"],
    "section": "api.md 3.1",
    "expected": "a | b",
    "observed": "c\nd",
    "seed": 7,
    "outcome": "failed",
}

NOT_BUILT_STEP = {
    **FAILED_CHECK,
    "test": "tests/conformance/tests/start.rs::stops_early",
    "requirements": [],
    "expected": "cpb_core_create_group returns CPB_STATUS_OK",
    "observed": "cpb_core_create_group returned CPB_STATUS_NOT_BUILT",
}

SKIPPED_CHECK = {
    **FAILED_CHECK,
    "test": "tests/conformance/tests/start.rs::passes",
    "requirements": [],
    "expected": "suite 0x0005",
    "observed": "the build does not support suite 0x0005",
    "outcome": "skipped",
}


class TestOutputTest(unittest.TestCase):
    def test_statuses_and_reports_are_read(self) -> None:
        run = write_results.parse_test_output(TEST_OUTPUT)
        self.assertEqual(run.statuses["tests/start.rs::passes"], "ok")
        self.assertEqual(run.statuses["tests/start.rs::stops_early"], "FAILED")
        self.assertIn("broke a rule", run.reports["tests/start.rs::stops_early"])
        self.assertEqual(run.reports["tests/start.rs::checks_and_fails"], "Error: expected one thing")

    def test_only_failures_without_a_failed_check_are_listed_apart(self) -> None:
        run = write_results.parse_test_output(TEST_OUTPUT)
        rows = write_results.unreported_failures(run, [FAILED_CHECK])
        self.assertEqual([row[0] for row in rows], ["tests/start.rs::panics", "tests/start.rs::stops_early"])

    def test_no_line_that_could_show_the_source_is_kept(self) -> None:
        run = write_results.parse_test_output(TEST_OUTPUT)
        rows = write_results.unreported_failures(run, [FAILED_CHECK])
        text = " ".join(str(row[1]) for row in rows)
        self.assertNotIn("start.rs:40", text)
        self.assertNotIn("secret_expression", text)
        self.assertNotIn("panicked", text)
        self.assertIn("a part out of order", text)


# Values of cpb_build_features: the host alone, and the private key of the device alone.
HOST_ONLY = 1
KEY_IN_LIBRARY_ONLY = 4
WITHOUT_THE_HOST = write_results.functions_left_out(KEY_IN_LIBRARY_ONLY)
STOPPED_TEST = ("start.rs", "stops_early")


class GroupTest(unittest.TestCase):
    def test_each_test_is_counted_in_one_group(self) -> None:
        run = write_results.parse_test_output(TEST_OUTPUT)
        results = [FAILED_CHECK, NOT_BUILT_STEP, SKIPPED_CHECK]
        groups = write_results.group_tests(run.statuses, results, WITHOUT_THE_HOST)
        self.assertEqual(groups.not_built, {STOPPED_TEST: ["cpb_core_create_group"]})
        self.assertEqual(groups.failed, ["tests/start.rs::checks_and_fails", "tests/start.rs::panics"])
        self.assertEqual(groups.skipped, ["tests/start.rs::passes"])
        self.assertEqual(groups.passed, [])

    def test_a_divergence_that_names_not_built_is_not_counted_as_stopped(self) -> None:
        divergence = {**NOT_BUILT_STEP, "observed": "features 0x7; creating the group CPB_STATUS_NOT_BUILT"}
        run = write_results.parse_test_output(TEST_OUTPUT)
        groups = write_results.group_tests(run.statuses, [divergence], WITHOUT_THE_HOST)
        self.assertEqual(groups.not_built, {})
        self.assertIn("tests/start.rs::stops_early", groups.failed)

    def test_not_built_of_a_function_the_build_has_is_listed_apart(self) -> None:
        run = write_results.parse_test_output(TEST_OUTPUT)
        mandatory = {**NOT_BUILT_STEP, "observed": "cpb_core_receive returned CPB_STATUS_NOT_BUILT"}
        with_the_host = write_results.functions_left_out(HOST_ONLY)
        create, receive = "cpb_core_create_group", "cpb_core_receive"
        for results, left_out, functions in (
            ([mandatory], WITHOUT_THE_HOST, [receive]),
            ([NOT_BUILT_STEP], with_the_host, [create]),
            ([mandatory, NOT_BUILT_STEP, mandatory], WITHOUT_THE_HOST, [create, receive]),
        ):
            groups = write_results.group_tests(run.statuses, results, left_out)
            self.assertEqual(groups.not_built, {})
            self.assertEqual(groups.undeclared, {STOPPED_TEST: functions})
            rows = write_results.not_built_rows(groups.undeclared, results)
            self.assertEqual(rows, [[NOT_BUILT_STEP["test"], NOT_BUILT_STEP["section"], ", ".join(functions)]])

    def test_another_failed_check_is_not_hidden_behind_not_built(self) -> None:
        run = write_results.parse_test_output(TEST_OUTPUT)
        later = {**NOT_BUILT_STEP, "observed": "a packet was taken twice"}
        groups = write_results.group_tests(run.statuses, [NOT_BUILT_STEP, later], WITHOUT_THE_HOST)
        self.assertEqual(groups.not_built, {})
        self.assertIn("tests/start.rs::stops_early", groups.failed)

    def test_a_failed_check_of_a_test_that_ended_well_is_a_failure(self) -> None:
        run = write_results.parse_test_output(TEST_OUTPUT)
        groups = write_results.group_tests(run.statuses, [{**SKIPPED_CHECK, "outcome": "failed"}])
        self.assertIn("tests/start.rs::passes", groups.failed)

    def test_tests_of_one_name_in_two_files_stay_apart(self) -> None:
        run = write_results.parse_test_output(TEST_OUTPUT)
        elsewhere = {**FAILED_CHECK, "test": "tests/conformance/tests/other.rs::passes"}
        groups = write_results.group_tests(run.statuses, [elsewhere])
        self.assertEqual(groups.passed, ["tests/start.rs::passes"])

    def test_the_functions_a_build_leaves_out(self) -> None:
        self.assertEqual(write_results.functions_left_out(None), frozenset())
        self.assertIn("cpb_core_draft_begin", WITHOUT_THE_HOST)
        self.assertNotIn("cpb_core_receive", WITHOUT_THE_HOST)
        self.assertEqual(
            write_results.functions_left_out(HOST_ONLY),
            frozenset({"cpb_core_generate_device_key", "cpb_make_owner_key_pair", "cpb_sign_with_owner_key"}),
        )

    def test_each_function_of_a_part_is_in_the_interface(self) -> None:
        with write_results.INTERFACE.open("rb") as handle:
            names = {function["name"] for function in tomllib.load(handle)["function"]}
        self.assertEqual(set(write_results.FUNCTIONS_OF_A_PART) - names, set())

    def test_failures_leave_out_the_tests_stopped_on_not_built(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "results.jsonl"
            lines = [FAILED_CHECK, NOT_BUILT_STEP, SKIPPED_CHECK]
            log.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
            output = Path(folder) / "test-output.txt"
            output.write_text(TEST_OUTPUT, encoding="utf-8")
            target = Path(folder) / "results.md"
            arguments = ["--commit", "0", "--output", str(target), "--results-log", str(log)]
            arguments += ["--build-features", str(KEY_IN_LIBRARY_ONLY)]
            self.assertEqual(write_results.main([*arguments, "--test-output", str(output)]), 0)
            text = target.read_text(encoding="utf-8")
        failures = text.split("## Failures", 1)[1].split("## Tests That Stopped", 1)[0]
        self.assertNotIn("stops_early", failures)
        self.assertIn("| tests/conformance/tests/start.rs::stops_early | api.md 3.1 | cpb_core_create_group |", text)
        self.assertIn("2 failed for another reason", text)
        self.assertIn("1 stopped on CPB_STATUS_NOT_BUILT of a part left out, 0 on CPB_STATUS_NOT_BUILT", text)
        self.assertIn("the build does not support suite 0x0005", text)


class FileTest(unittest.TestCase):
    def test_cells_keep_the_table_whole(self) -> None:
        self.assertEqual(write_results.cell("a | b\nc"), "a \\| b<br>c")

    def test_file_lists_failures_and_requirements_outside(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "results.jsonl"
            log.write_text(json.dumps(FAILED_CHECK) + "\n", encoding="utf-8")
            output = Path(folder) / "test-output.txt"
            output.write_text(TEST_OUTPUT, encoding="utf-8")
            target = Path(folder) / "results.md"
            arguments = [
                "--commit",
                "0" * write_results.COMMIT_NAME_DIGITS,
                "--output",
                str(target),
                "--results-log",
                str(log),
                "--test-output",
                str(output),
            ]
            self.assertEqual(write_results.main(arguments), 0)
            text = target.read_text(encoding="utf-8")
        self.assertIn("| tests/conformance/tests/start.rs::checks_and_fails | F-036 |", text)
        self.assertIn("tests/start.rs::stops_early", text)
        self.assertIn("| F-023 |", text)
        self.assertIn("| F-028 |", text[text.index("## Checked Only in Part") :])

    def test_failed_build_says_so_and_nothing_else(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "results.md"
            arguments = ["--commit", "abc", "--output", str(target), "--build-failure", "exit status 101"]
            self.assertEqual(write_results.main(arguments), 0)
            text = target.read_text(encoding="utf-8")
        self.assertIn("exit status 101", text)
        self.assertNotIn("## Failures", text)


# The exit status of `cargo test` when a test failed.
FAILED_RUN_STATUS = "101"
CRASHED_OUTPUT = """\
     Running tests/start.rs (target/debug/deps/start-0123)

running 1 test
test passes ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out

     Running tests/seed.rs (target/debug/deps/seed-4567)

running 1 test
error: test failed, to rerun pass `--test seed`
"""


CRASHED_UNIT_TESTS = """\
     Running unittests src/lib.rs (target/debug/deps/cpb_conformance-0123)

running 1 test
     Running tests/start.rs (target/debug/deps/start-0123)

running 1 test
test passes ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out

     Running unittests src/lib.rs (target/debug/deps/cpb_simulator-0123)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out

     Running tests/seed.rs (target/debug/deps/seed-4567)

running 1 test
   Doc-tests cpb_simulator

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
"""


class ExitStatusTest(unittest.TestCase):
    def test_a_crash_is_not_covered_by_the_program_after_it(self) -> None:
        run = write_results.parse_test_output(CRASHED_UNIT_TESTS)
        crashed = "unittests src/lib.rs (target/debug/deps/cpb_conformance-0123)"
        self.assertEqual(run.unended, [crashed, "tests/seed.rs"])

    def test_a_program_that_crashed_and_the_exit_status_are_named(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "test-output.txt"
            output.write_text(CRASHED_OUTPUT, encoding="utf-8")
            results = Path(folder) / "results.md"
            write_results.main(
                [
                    "--commit",
                    "abc",
                    "--output",
                    str(results),
                    "--test-output",
                    str(output),
                    "--exit-status",
                    FAILED_RUN_STATUS,
                ],
            )
            text = results.read_text(encoding="utf-8")
        self.assertIn(f"- Exit status of the test run: {FAILED_RUN_STATUS}.", text)
        self.assertIn("- Test programs that ended without reporting their tests: 1.", text)
        self.assertIn("| tests/seed.rs |", text)
        self.assertNotIn("| tests/start.rs |", text)


FILTERED_OUTPUT = """\
     Running tests/fuzz_inputs.rs (target/debug/deps/fuzz_inputs-0123)

running 1 test
test fuzz_messages ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out

     Running tests/start.rs (target/debug/deps/start-4567)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out
"""
FILTER = "fuzz_"
LEFT_OUT = 8


class FilterTest(unittest.TestCase):
    def test_the_filter_and_the_tests_it_left_out_are_named(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "test-output.txt"
            output.write_text(FILTERED_OUTPUT, encoding="utf-8")
            results = Path(folder) / "results.md"
            write_results.main(
                ["--commit", "abc", "--output", str(results), "--test-output", str(output), "--test-filter", FILTER],
            )
            text = results.read_text(encoding="utf-8")
        self.assertIn(f"- Only tests whose names contain `{FILTER}` ran; tests not run: {LEFT_OUT}.", text)


if __name__ == "__main__":
    unittest.main()

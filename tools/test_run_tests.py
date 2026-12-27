# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of tools/run_tests.py."""

from __future__ import annotations

import argparse
import contextlib
import io
import signal
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import run_tests
import write_results

PACKAGE = Path("/work/tests/conformance")
JOBS = 3
TESTS_IN_THE_PROGRAM = 12
# As many parts as divide the tests of the program unevenly.
PARTS = 5
# A program that answers as a Rust test program does, for the one test it is asked to run.
PROGRAM = """#!/bin/sh
case $2 in
passes*) echo "test $2 ... ok"; echo; echo "test result: ok. 1 passed" ;;
fails) echo "test $2 ... FAILED"; echo; echo "test result: FAILED. 0 passed"; exit 101 ;;
crashes) printf 'test %s ... ' "$2"; kill -ABRT $$ ;;
esac
"""


def artifact(kind: str, source: str) -> dict[str, object]:
    return {
        "reason": "compiler-artifact",
        "executable": "/target/program",
        "profile": {"test": True},
        "manifest_path": str(PACKAGE / "Cargo.toml"),
        "target": {"kind": [kind], "src_path": str(PACKAGE / source)},
    }


def printed(tests: list[str], jobs: int) -> tuple[int, write_results.TestRun]:
    """Runs `tests` of a program that stands in for a Rust one; gives the exit status and what
    tools/write_results.py reads in what was printed."""
    output = io.StringIO()
    with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(output):
        path = Path(folder) / "program"
        path.write_text(PROGRAM, encoding="utf-8")
        path.chmod(stat.S_IRWXU)
        program = run_tests.Program(str(path), Path(folder), "tests/start.rs")
        status = run_tests.run_all([(program, test) for test in tests], jobs)
    return status, write_results.parse_test_output(output.getvalue())


class ProgramTest(unittest.TestCase):
    def test_a_program_has_the_name_cargo_gives_it(self) -> None:
        of_tests = run_tests.test_program(artifact("test", "tests/start.rs"))
        of_a_crate = run_tests.test_program(artifact("lib", "src/lib.rs"))
        self.assertEqual(of_tests, run_tests.Program("/target/program", PACKAGE, "tests/start.rs"))
        self.assertEqual(of_a_crate, run_tests.Program("/target/program", PACKAGE, "unittests src/lib.rs"))

    def test_what_is_no_test_program_is_passed_over(self) -> None:
        library = {**artifact("lib", "src/lib.rs"), "executable": None}
        self.assertIsNone(run_tests.test_program(library))
        self.assertIsNone(run_tests.test_program({"reason": "build-finished", "success": True}))


class ChoiceTest(unittest.TestCase):
    def test_long_tests_run_first_and_the_others_keep_their_order(self) -> None:
        tests = [("one", "start"), ("one", "long_life"), ("two", "tests::again"), ("two", "tests::long_search")]
        first = [("one", "long_life"), ("two", "tests::long_search"), ("one", "start"), ("two", "tests::again")]
        self.assertEqual(run_tests.long_ones_first(tests), first)

    def test_long_tests_run_only_when_asked(self) -> None:
        self.assertFalse(run_tests.is_chosen("long_run", long_too=False, text=""))
        self.assertFalse(run_tests.is_chosen("tests::long_run", long_too=False, text=""))
        self.assertTrue(run_tests.is_chosen("long_run", long_too=True, text=""))
        self.assertTrue(run_tests.is_chosen("a_message_too_long_to_hold", long_too=False, text=""))

    def test_the_filter_is_a_part_of_the_name(self) -> None:
        self.assertTrue(run_tests.is_chosen("fuzz_messages", long_too=False, text="fuzz_"))
        self.assertFalse(run_tests.is_chosen("start", long_too=False, text="fuzz_"))


class PartTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tests = [
            (run_tests.Program(f"/target/{program}", PACKAGE, f"tests/{program}.rs"), f"test_{number}")
            for program in ("start", "events")
            for number in range(TESTS_IN_THE_PROGRAM)
        ]
        self.parts = [run_tests.tests_of_part(self.tests, run_tests.part(f"{n}/{PARTS}")) for n in range(1, PARTS + 1)]

    def test_every_test_is_in_exactly_one_part(self) -> None:
        dealt = [test for tests in self.parts for test in tests]
        self.assertEqual(len(dealt), len(self.tests))
        self.assertEqual(set(dealt), set(self.tests))

    def test_the_parts_differ_by_at_most_one_test(self) -> None:
        sizes = [len(tests) for tests in self.parts]
        self.assertLessEqual(max(sizes) - min(sizes), 1)

    def test_the_parts_do_not_depend_on_the_order_of_the_build(self) -> None:
        backwards = self.tests[::-1]
        for number, tests in enumerate(self.parts, start=1):
            self.assertEqual(run_tests.tests_of_part(backwards, run_tests.Part(number, PARTS)), tests)

    def test_one_part_of_one_is_every_test(self) -> None:
        self.assertEqual(set(run_tests.tests_of_part(self.tests, run_tests.part("1/1"))), set(self.tests))

    def test_what_names_no_part_is_refused(self) -> None:
        for text in ("", "1", "0/3", "4/3", "1/0", "a/3", "1/", "-1/3", "1/3/3"):
            with self.subTest(text), self.assertRaises(argparse.ArgumentTypeError):
                run_tests.part(text)

    def test_a_part_without_a_test_fails(self) -> None:
        output = io.StringIO()
        with mock.patch.object(run_tests, "build", return_value=[]), contextlib.redirect_stdout(output):
            status = run_tests.main(["--part", "1/3"])
        self.assertEqual(status, run_tests.SOME_FAILED)
        self.assertIn("part 1 of 3 has no test", output.getvalue())


class RunTest(unittest.TestCase):
    def test_every_test_is_reported_whole_when_several_run_at_once(self) -> None:
        tests = [f"passes_{number}" for number in range(TESTS_IN_THE_PROGRAM)]
        status, run = printed(tests, JOBS)
        self.assertEqual(status, run_tests.ALL_PASSED)
        self.assertEqual(run.statuses, {f"tests/start.rs::{test}": "ok" for test in tests})
        self.assertEqual(run.unended, [])

    def test_one_failed_test_fails_the_run(self) -> None:
        status, run = printed(["fails", "passes"], JOBS)
        self.assertEqual(status, run_tests.SOME_FAILED)
        self.assertEqual(run.statuses, {"tests/start.rs::fails": "FAILED", "tests/start.rs::passes": "ok"})

    def test_the_tests_that_failed_are_named_at_the_end(self) -> None:
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(output):
            path = Path(folder) / "program"
            path.write_text(PROGRAM, encoding="utf-8")
            path.chmod(stat.S_IRWXU)
            program = run_tests.Program(str(path), Path(folder), "tests/start.rs")
            run_tests.run_all([(program, test) for test in ("fails", "passes", "crashes")], JOBS)
        ends = ["failed: tests/start.rs::crashes", "failed: tests/start.rs::fails"]
        self.assertEqual(output.getvalue().splitlines()[-len(ends) :], ends)

    def test_a_program_that_crashes_fails_its_test_alone(self) -> None:
        status, run = printed(["crashes", "passes"], 1)
        self.assertEqual(status, run_tests.SOME_FAILED)
        self.assertEqual(run.statuses, {"tests/start.rs::crashes": "FAILED", "tests/start.rs::passes": "ok"})
        self.assertEqual(run.unended, ["tests/start.rs"])
        self.assertIn(f"signal {int(signal.SIGABRT)}", run.reports["tests/start.rs::crashes"])


if __name__ == "__main__":
    unittest.main()

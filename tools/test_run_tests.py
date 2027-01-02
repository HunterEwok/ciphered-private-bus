# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of tools/run_tests.py."""

from __future__ import annotations

import argparse
import contextlib
import io
import math
import re
import signal
import stat
import tempfile
import tomllib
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
CIPHER_SUITES = ["0x0001", "0x0002"]
# A program that answers as a Rust test program does, for the one test it is asked to run.
PROGRAM = """#!/bin/sh
case $2 in
passes*) echo "test $2 ... ok"; echo; echo "test result: ok. 1 passed" ;;
fails) echo "test $2 ... FAILED"; echo; echo "test result: FAILED. 0 passed"; exit 101 ;;
crashes) printf 'test %s ... ' "$2"; kill -ABRT $$ ;;
by_suite)
    for suite in ${CPB_CONFORMANCE_ONLY_SUITE:-0x0001 0x0002}; do
        echo "{\\"suite\\": \\"$suite\\", \\"all\\": 3, \\"library\\": 2, \\"captured_devices\\": 1}" >>"$CPB_TIMES_LOG"
    done
    if [ "$CPB_CONFORMANCE_ONLY_SUITE" = 0x0001 ]; then
        echo "test $2 ... FAILED"; echo; echo "test result: FAILED. 0 passed"; exit 101
    fi
    echo "test $2 ... ok"; echo; echo "test result: ok. 1 passed" ;;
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
        status = run_tests.run_all([run_tests.Task(program, test) for test in tests], jobs)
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
    def test_long_tests_run_only_when_asked(self) -> None:
        self.assertFalse(run_tests.is_chosen("long_run", long_too=False, text=""))
        self.assertFalse(run_tests.is_chosen("tests::long_run", long_too=False, text=""))
        self.assertTrue(run_tests.is_chosen("long_run", long_too=True, text=""))
        self.assertTrue(run_tests.is_chosen("a_message_too_long_to_hold", long_too=False, text=""))

    def test_the_filter_is_a_part_of_the_name(self) -> None:
        self.assertTrue(run_tests.is_chosen("fuzz_messages", long_too=False, text="fuzz_"))
        self.assertFalse(run_tests.is_chosen("start", long_too=False, text="fuzz_"))


class TaskTest(unittest.TestCase):
    def setUp(self) -> None:
        self.program = run_tests.Program("/target/start", PACKAGE, "tests/start.rs")
        self.long = run_tests.LongTests(
            {"tests/start.rs::every_suite": {"0x0002": 60}}, {"tests/start.rs::one_suite": 30}
        )

    def tasks(self, test: str, cipher_suites: list[str]) -> list[tuple[str | None, float]]:
        tasks = self.long.tasks(self.program, test, cipher_suites)
        return [(task.cipher_suite, task.seconds) for task in tasks]

    def test_a_long_test_of_every_suite_gets_a_process_for_each(self) -> None:
        another = run_tests.SECONDS_OF_ANOTHER_TEST
        self.assertEqual(self.tasks("every_suite", CIPHER_SUITES), [("0x0001", another), ("0x0002", 60)])
        self.assertEqual(self.tasks("one_suite", CIPHER_SUITES), [(None, 30)])
        self.assertEqual(self.tasks("another", CIPHER_SUITES), [(None, another)])

    def test_a_library_of_one_suite_or_none_gives_nothing_to_split(self) -> None:
        for cipher_suites in ([], CIPHER_SUITES[:1]):
            self.assertEqual(self.tasks("every_suite", cipher_suites), [(None, 60)])

    def test_the_longest_start_first_and_the_others_keep_their_order(self) -> None:
        names = ("start", "one_suite", "tests::again", "tests::long_search", "every_suite")
        tasks = [task for name in names for task in self.long.tasks(self.program, name, [])]
        first = ["tests::long_search", "every_suite", "one_suite", "start", "tests::again"]
        self.assertEqual([task.test for task in run_tests.longest_first(tasks)], first)

    def test_every_named_long_test_exists_and_takes_its_suites_as_asked(self) -> None:
        named = run_tests.long_tests()
        self.assertFalse(set(named.each_suite_apart) & set(named.whole))
        for name in [*named.each_suite_apart, *named.whole]:
            with self.subTest(name):
                path, _, test = name.partition("::")
                source = (run_tests.TESTS / "conformance" / path).read_text(encoding="utf-8")
                # A test function, or the line of one in the table of a macro.
                found = re.search(rf"\n(fn {test}\(\) |    {test}: )", source)
                self.assertTrue(found)
                rest = source[found.end() :]
                if name in named.each_suite_apart:
                    self.assertRegex(rest.partition("\n}\n")[0], r"supported_suites\(|both_ways\(")

    def test_every_test_run_only_when_asked_for_has_its_seconds(self) -> None:
        named = run_tests.long_tests()
        for source in sorted((run_tests.TESTS / "conformance" / "tests").glob("*.rs")):
            for test in re.findall(r"\nfn (long_\w+)\(\) ", source.read_text(encoding="utf-8")):
                with self.subTest(test):
                    self.assertIn(f"tests/{source.name}::{test}", {**named.each_suite_apart, **named.whole})

    def test_no_library_supports_no_suite(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(run_tests.supported_cipher_suites(folder), [])
        self.assertEqual(run_tests.supported_cipher_suites(None), [])


class PartTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tasks = [
            run_tests.Task(run_tests.Program(f"/target/{program}", PACKAGE, f"tests/{program}.rs"), f"test_{number}")
            for program in ("start", "events")
            for number in range(TESTS_IN_THE_PROGRAM)
        ]
        self.parts = self.parts_of(self.tasks)

    def parts_of(self, tasks: list[run_tests.Task]) -> list[list[run_tests.Task]]:
        return [run_tests.tasks_of_part(tasks, run_tests.part(f"{n}/{PARTS}")) for n in range(1, PARTS + 1)]

    def test_every_test_is_in_exactly_one_part(self) -> None:
        dealt = [task for tasks in self.parts for task in tasks]
        self.assertEqual(len(dealt), len(self.tasks))
        self.assertEqual(set(dealt), set(self.tasks))

    def test_parts_of_equal_tests_differ_by_at_most_one(self) -> None:
        sizes = [len(tasks) for tasks in self.parts]
        self.assertLessEqual(max(sizes) - min(sizes), 1)

    def test_a_long_test_has_a_part_with_less_beside_it(self) -> None:
        whole = sum(task.seconds for task in self.tasks)
        for seconds in (whole, math.inf):
            long = run_tests.Task(self.tasks[0].program, "long_life", None, seconds)
            another = run_tests.Task(self.tasks[0].program, "slow", None, whole)
            alone = [tasks for tasks in self.parts_of([*self.tasks, long, another]) if {long, another} & set(tasks)]
            self.assertEqual(sorted(alone, key=lambda tasks: tasks[0].test), [[long], [another]])

    def test_the_parts_do_not_depend_on_the_order_of_the_build(self) -> None:
        self.assertEqual(self.parts_of(self.tasks[::-1]), self.parts)

    def test_one_part_of_one_is_every_test(self) -> None:
        self.assertEqual(set(run_tests.tasks_of_part(self.tasks, run_tests.part("1/1"))), set(self.tasks))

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


class CipherSuitesTest(unittest.TestCase):
    """The option --cipher-suites, for the tests of the application protocols."""

    def run_with(self, *options: str) -> list[tuple[str, str | None]]:
        """The tests that run with a library of two suites, each with its suite."""
        program = run_tests.Program("/target/requests", PACKAGE, "tests/requests.rs")
        with (
            mock.patch.object(run_tests, "supported_cipher_suites", return_value=CIPHER_SUITES),
            mock.patch.object(run_tests, "build", return_value=[program]),
            mock.patch.object(run_tests, "tests_of", return_value=["asks", "answers"]),
            mock.patch.object(run_tests, "run_all", return_value=run_tests.ALL_PASSED) as run_all,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            run_tests.main(list(options))
        return sorted((task.test, task.cipher_suite) for task in run_all.call_args.args[0])

    def test_each_test_runs_in_each_named_suite(self) -> None:
        options = ("--suite", "application-protocols")
        self.assertEqual(self.run_with(*options), [("answers", None), ("asks", None)])
        both = [(test, suite) for test in ("answers", "asks") for suite in CIPHER_SUITES]
        self.assertEqual(self.run_with(*options, "--cipher-suites", *CIPHER_SUITES), both)

    def test_a_suite_the_library_lacks_and_the_core_are_refused(self) -> None:
        for options, said in (
            (["--suite", "application-protocols", "--cipher-suites", "0x0001", "0x0009"], "does not support 0x0009"),
            (["--cipher-suites", "0x0001"], "those of the core choose theirs"),
        ):
            printed = io.StringIO()
            with self.subTest(said), contextlib.redirect_stderr(printed), self.assertRaises(SystemExit):
                self.run_with(*options)
            self.assertIn(said, printed.getvalue())

    def test_every_suite_runs_for_a_pull_request_or_at_night(self) -> None:
        named = []
        for workflow in ("real-core.yml", "nightly.yml"):
            text = (run_tests.ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8")
            named += re.findall(r"\n +CIPHER_SUITES: (.+)", text)
        interface = tomllib.loads(run_tests.INTERFACE.read_text(encoding="utf-8"))
        suites = next(each["values"] for each in interface["enum"] if each["name"] == "cpb_cipher_suite")
        defined = [f"0x{suite['value']:04X}" for suite in suites if "_PRIVATE_USE_" not in suite["name"]]
        self.assertEqual(sorted(" ".join(named).split()), sorted(defined))


class RunTest(unittest.TestCase):
    def printed_of(self, cipher_suites: list[str | None]) -> str:
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(output):
            path = Path(folder) / "program"
            path.write_text(PROGRAM, encoding="utf-8")
            path.chmod(stat.S_IRWXU)
            program = run_tests.Program(str(path), Path(folder), "tests/start.rs")
            run_tests.run_all([run_tests.Task(program, "by_suite", suite) for suite in cipher_suites], JOBS)
        return output.getvalue()

    def test_a_test_that_fails_for_one_cipher_suite_failed(self) -> None:
        # The suite that passes ends last or first: the result is the same.
        output = self.printed_of(["0x0001", "0x0002"])
        self.assertIn("\nfailed: tests/start.rs::by_suite (cipher suite 0x0001)\n", output)
        backwards = "\n".join(f"     Running {each}" for each in reversed(output.split("     Running ")[1:]))
        for text in (output, backwards):
            self.assertEqual(write_results.parse_test_output(text).statuses, {"tests/start.rs::by_suite": "FAILED"})

    def test_the_table_says_where_the_time_of_a_test_went(self) -> None:
        with mock.patch.object(run_tests, "LISTED_FROM", 0):
            lines = self.printed_of([None]).splitlines()
        table = lines[lines.index(run_tests.HEAD_OF_THE_TABLE) + 1 :]
        self.assertRegex(table[0], r"^ +\d+\.\d +4\.0 +2\.0 tests/start\.rs::by_suite$")
        of_suites = [f"      3.0       2.0       1.0     cipher suite {suite}" for suite in CIPHER_SUITES]
        self.assertEqual(table[1:-1], of_suites)
        self.assertRegex(table[-1], r" 4\.0 +2\.0 all tests$")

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
            run_tests.run_all([run_tests.Task(program, test) for test in ("fails", "passes", "crashes")], JOBS)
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

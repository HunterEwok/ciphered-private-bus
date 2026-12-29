# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of tools/run_memory_checks.py and tools/memory_reports.py, with shell scripts in place of the test
programs, and with reports as the checkers write them."""

from __future__ import annotations

import contextlib
import dataclasses
import io
import os
import signal
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import memory_reports
import run_memory_checks
import run_tests
from memory_reports import CALLED_BY_THE_LIBRARY, IN_THE_LIBRARY, OUTSIDE
from random_findings import Findings
from run_memory_checks import Checker, Run, Test

JOBS = 3
NO_REPORT = 1000.0
MUCH_MEMORY = 1024**5
EXECUTABLE = 0o700
TESTS_PASSED = 5

OVERFLOW = """
=================================================================
==17==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7b85 at pc 0x7f65 bp 0x7b65 sp 0x7b64
WRITE of size 1 at 0x7b85 thread T1
    #0 0x55b9 (/programs/packets-1) __asan_memcpy <null>
    #1 0x7f65 (/library/libcpb.so) core::ptr::write /rustc/78147/library/core/src/ptr/mod.rs:5:1
    #2 0x7f65 (/library/libcpb.so) write_header /source/header.c:143:68
    #3 0x55b9 (/programs/packets-1) packets::one /source/tests/packets.rs:67:14

0x7b85 is located 0 bytes after 8-byte region
allocated by thread T1 here:
    #0 0x55b9 (/programs/packets-1) malloc <null>
    #1 0x55b9 (/programs/packets-1) packets::one /source/tests/packets.rs:60:1

SUMMARY: AddressSanitizer: heap-buffer-overflow /source/header.c:143:68 in write_header
"""
LEAKS = """
==17==ERROR: LeakSanitizer: detected memory leaks

Direct leak of 77 byte(s) in 1 object(s) allocated from:
    #0 0x561b (/programs/packets-1) malloc <null>
    #1 0x561b (/programs/packets-1) store::write /source/store.rs:9:1
    #2 0x7fb5 (/library/libcpb.so) cpb_core_receive /source/lib.rs:144:57
    #3 0x561b (/programs/packets-1) packets::one /source/tests/packets.rs:67:14

Direct leak of 5 byte(s) in 1 object(s) allocated from:
    #0 0x561b (/programs/packets-1) realloc <null>
    #1 0x561b (/programs/packets-1) alloc::grow <null>
    #2 0x561b (/programs/packets-1) packets::one /source/tests/packets.rs:67:14

Indirect leak of 5 byte(s) in 1 object(s) allocated from:
    #0 0x561b (/programs/packets-1) malloc <null>

SUMMARY: AddressSanitizer: 87 byte(s) leaked in 3 allocation(s).
"""
UNDEFINED = """
==17==ERROR: AddressSanitizer: ILL on unknown address 0x7f04 (pc 0x7f04 bp 0x7b04 sp 0x7b04 T1)
    #0 0x7f04 (/library/libcpb.so) reduce /source/reduce.c:146:71
"""
FRAMES_OF_VALGRIND = """
  <stack>
    <frame><ip>0x4</ip><obj>/usr/libexec/valgrind/vgpreload_memcheck-amd64-linux.so</obj><fn>malloc</fn></frame>
    <frame><ip>0x5</ip><obj>/library/libcpb.so</obj><fn>open&lt;T&gt;</fn><dir>/source</dir><file>open.rs</file>
      <line>145</line></frame>
  </stack>
"""
VALGRIND = f"""<?xml version="1.0"?>
<valgrindoutput>
<error>
  <kind>UninitCondition</kind><what>Conditional jump or move depends on uninitialised value(s)</what>
  {FRAMES_OF_VALGRIND}
</error>
<error>
  <kind>Leak_DefinitelyLost</kind>
  <xwhat><text>77 bytes in 1 blocks are definitely lost in loss record 2 of 3</text></xwhat>
  {FRAMES_OF_VALGRIND}
</error>
<fatal_signal><signo>6</signo><signame>SIGABRT</signame>{FRAMES_OF_VALGRIND}</fatal_signal>
<error><kind>Inval
"""


class ReportsTest(unittest.TestCase):
    def test_an_error_in_the_library_names_its_first_place_there(self) -> None:
        (found,) = memory_reports.of_sanitizers(OVERFLOW)
        self.assertEqual(str(found), f"{IN_THE_LIBRARY}: heap-buffer-overflow, at write_header /source/header.c:143:68")

    def test_a_leak_belongs_to_the_code_that_asked_for_the_memory(self) -> None:
        by_a_function_the_library_called, by_the_test = memory_reports.of_sanitizers(LEAKS)
        self.assertEqual(by_a_function_the_library_called.owner, CALLED_BY_THE_LIBRARY)
        self.assertEqual(by_a_function_the_library_called.place, "store::write /source/store.rs:9:1")
        self.assertEqual(
            str(by_the_test),
            f"{OUTSIDE}: leak of 5 byte(s) in 1 object(s), at packets::one tests/packets.rs:67:14",
        )

    def test_a_check_of_undefined_behaviour_is_told_in_words(self) -> None:
        (found,) = memory_reports.of_sanitizers(UNDEFINED)
        self.assertIn("undefined behaviour", found.what)
        self.assertEqual(found.owner, IN_THE_LIBRARY)

    def test_the_reports_of_valgrind_are_read_also_without_their_end(self) -> None:
        found = memory_reports.of_valgrind(VALGRIND)
        self.assertEqual(
            [each.what for each in found],
            [
                "Conditional jump or move depends on uninitialised value(s)",
                "77 bytes in 1 blocks are definitely lost",
                memory_reports.WORDS_FOR_SIGNALS["ABRT"],
            ],
        )
        self.assertEqual(
            {(each.owner, each.place) for each in found}, {(IN_THE_LIBRARY, "open<T> /source/open.rs:145")}
        )

    def test_the_repeat_says_where_a_value_was_created(self) -> None:
        origin = "<auxwhat>Uninitialised value was created by a stack allocation</auxwhat>"
        first, rest = VALGRIND.split("</error>", 1)
        (found,) = memory_reports.origins_of_valgrind(f"{first}{origin}{FRAMES_OF_VALGRIND}</error>{rest}")
        self.assertIn("Conditional jump", found)
        self.assertIn(f"{IN_THE_LIBRARY}: Uninitialised value was created by a stack allocation, at open<T>", found)
        self.assertEqual(memory_reports.origins_of_valgrind(VALGRIND), [])

    def test_a_place_does_not_name_the_folder_of_the_build(self) -> None:
        built = OVERFLOW.replace("/source/header.c", "/builds/Ab3/checkout/crates/cpb-ffi/tests/header.c")
        (found,) = memory_reports.of_sanitizers(built)
        self.assertEqual(found.place, "write_header crates/cpb-ffi/tests/header.c:143:68")

    def test_no_report_is_read_where_there_is_none(self) -> None:
        self.assertEqual(memory_reports.of_sanitizers("==17==Processing suppressions\n"), [])
        self.assertEqual(memory_reports.of_valgrind(""), [])


class RunTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.checker = Checker(
            "sanitizers",
            is_library_sanitized=True,
            variables={},
            before=lambda folder: ["env", f"REPORT={folder}/report.17"],
            read=memory_reports.of_sanitizers,
        )

    def case(self, name: str, script: str) -> Test:
        path = self.folder / f"{name}.sh"
        path.write_text(f"#!/bin/sh\n{script}\n")
        path.chmod(EXECUTABLE)
        return Test(run_tests.CORE_SUITE, run_tests.Program(str(path), self.folder, "tests/packets.rs"), name)

    def reporting(self, name: str, report: str) -> Test:
        (self.folder / f"{name}.txt").write_text(report)
        return self.case(name, f'cat {self.folder}/{name}.txt > "$REPORT"; exit {run_memory_checks.REPORTED}')

    def go(self, *tests: Test, memory: int = MUCH_MEMORY) -> Run:
        run = Run(self.checker, tests, self.folder, Findings(self.folder / "findings"))
        with contextlib.redirect_stdout(io.StringIO()), mock.patch.object(run_memory_checks, "MEMORY_SECONDS", 0):
            run.go(JOBS, NO_REPORT, memory)
        self.assertEqual(run.broken, [])
        return run

    def test_every_test_runs_once(self) -> None:
        run = self.go(*(self.case(f"passes_{number}", 'echo "$2" >> ran.txt') for number in range(TESTS_PASSED)))
        ran = (self.folder / "ran.txt").read_text().split()
        self.assertEqual(sorted(ran), [f"passes_{number}" for number in range(TESTS_PASSED)])
        self.assertIn("5 of 5 tests done: 5 passed, 0 failed, 0 with a report\n", run.summary())
        self.assertTrue(run.summary().endswith("\nno findings"))

    def test_a_report_in_several_tests_is_one_kind_the_library_first(self) -> None:
        fails = self.case("fails", "echo Error: lost; exit 101")
        tests = [self.reporting("leaks", LEAKS), fails, *(self.reporting(name, OVERFLOW) for name in ("one", "two"))]
        run = self.go(*tests)
        outcomes, counts, first, second, *others = run.summary().splitlines()
        self.assertIn("4 of 4 tests done: 0 passed, 1 failed, 3 with a report", outcomes)
        self.assertIn(f"{IN_THE_LIBRARY}: kinds 1, tests 2; ", counts)
        self.assertIn(f"{OUTSIDE}: kinds 1, tests 1", counts)
        self.assertIn(f"cases 2, tests 2: one: {IN_THE_LIBRARY}", first.replace("two", "one"))
        self.assertIn("fails: no failed check: Error: lost", second)
        self.assertEqual(len(others), 2)

    def test_the_report_is_kept_with_the_command_that_repeats_it(self) -> None:
        self.go(self.reporting("one", OVERFLOW))
        case = self.folder / "findings" / "kind-1" / "case-1"
        self.assertIn("is located 0 bytes after 8-byte region", (case / "output.txt").read_text())
        self.assertIn("run_memory_checks.py sanitizers FOLDER --filter one\n", (case / "finding.txt").read_text())

    def test_the_first_report_of_a_kind_is_repeated_with_more_options(self) -> None:
        self.checker = dataclasses.replace(self.checker, when_repeated=["AGAIN=yes"])
        (self.folder / "report.txt").write_text(OVERFLOW)
        script = f'echo "$2 $AGAIN" >> ran.txt; cat {self.folder}/report.txt > "$REPORT"; exit 1'
        run = self.go(self.case("one", script), self.case("two", script))
        ran = (self.folder / "ran.txt").read_text()
        self.assertEqual(ran.count("yes"), 1)
        self.assertEqual(len(ran.splitlines()), len(run.tests) + 1)
        said = (self.folder / "findings" / "kind-1" / "case-1" / "again.txt").read_text()
        self.assertIn("once more with AGAIN=yes: with a report.", said)
        self.assertIn("is located 0 bytes after 8-byte region", said)

    def test_a_test_that_is_ended_for_its_memory_is_a_finding(self) -> None:
        run = self.go(self.case("large", "sleep 1000"), memory=0)
        self.assertIn("held the most memory", run.summary())


class MainTest(unittest.TestCase):
    def test_the_longest_tests_start_first(self) -> None:
        program = run_tests.Program("/bin/sh", Path("/"), "tests/packets.rs")
        names = ["first", "measured", "module::long_second", "third", "long_other", "of_every_suite"]
        measured = {f"tests/packets.rs::{name}": seconds for name, seconds in (("measured", 30), ("long_other", 20))}
        by_suite = {"tests/packets.rs::of_every_suite": {"0x0001": 15, "0x0002": 10}}
        with (
            mock.patch.object(run_tests, "SUITES", (run_tests.CORE_SUITE,)),
            mock.patch.object(run_tests, "build", return_value=[program]),
            mock.patch.object(run_tests, "tests_of", return_value=names),
            mock.patch.object(run_tests, "long_tests", return_value=run_tests.LongTests(by_suite, measured)),
        ):
            tests = run_memory_checks.tests_of_the_suites("")
            chosen = run_memory_checks.tests_of_the_suites("ir")
        # One that is long by its name and has not been measured counts as the longest.
        expected = ["module::long_second", "measured", "of_every_suite", "long_other", "first", "third"]
        self.assertEqual([test.name for test in tests or []], expected)
        self.assertEqual([test.is_long for test in tests or []], [True] * 4 + [False] * 2)
        self.assertEqual([test.name for test in chosen or []], ["first", "third"])

    def test_a_stop_by_hand_ends_the_run_and_says_what_was_done(self) -> None:
        printed = io.StringIO()
        earlier = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)}
        self.addCleanup(lambda: [signal.signal(number, handler) for number, handler in earlier.items()])
        program = run_tests.Program("/bin/sh", Path("/"), "tests/packets.rs")
        seconds = {"first": run_tests.SECONDS_OF_ANOTHER_TEST, "second": 30}
        tests = [Test(run_tests.CORE_SUITE, program, name, each) for name, each in seconds.items()]
        waits = Checker("sanitizers", True, {}, lambda _: ["sh", "-c", "sleep 1000"], memory_reports.of_sanitizers)
        timer = threading.Timer(1, os.kill, (os.getpid(), signal.SIGINT))
        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch.object(run_memory_checks, "tests_of_the_suites", return_value=tests),
            mock.patch.object(run_memory_checks, "is_sanitized", return_value=True),
            mock.patch.dict(run_memory_checks.CHECKERS, {"sanitizers": lambda: waits}),
            mock.patch.dict(os.environ, {run_memory_checks.LIBRARY_VARIABLE: "/library"}),
            contextlib.redirect_stdout(printed),
        ):
            timer.start()
            status = run_memory_checks.main(["sanitizers", folder, "--jobs=1"])
        self.assertEqual(status, run_tests.STOPPED)
        self.assertIn("2 tests, 1 long ones first, 1 side by side", printed.getvalue())
        self.assertIn("0 of 2 tests done", printed.getvalue())

    def test_valgrind_and_the_repeat_of_a_finding_get_the_suppressions(self) -> None:
        with (
            tempfile.NamedTemporaryFile() as file,
            mock.patch.dict(os.environ, {run_memory_checks.LIBRARY_VARIABLE: "/library"}),
        ):
            given = run_memory_checks.read_arguments(["valgrind", "/new", f"--suppressions={file.name}"])
            checker = run_memory_checks.valgrind(given.suppressions)
            self.assertIn(f"--suppressions={file.name}", checker.before(Path("/new")))
            self.assertEqual(checker.options, f" --suppressions {file.name}")
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                run_memory_checks.read_arguments(["sanitizers", "/new", f"--suppressions={file.name}"])
        self.assertFalse(any("suppressions" in word for word in run_memory_checks.valgrind().before(Path("/new"))))

    def test_a_library_of_the_other_build_is_refused(self) -> None:
        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch.object(run_memory_checks, "is_sanitized", return_value=True),
            mock.patch.dict(os.environ, {run_memory_checks.LIBRARY_VARIABLE: "/library"}),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(run_memory_checks.main(["valgrind", folder]), run_memory_checks.NOT_STARTED)


if __name__ == "__main__":
    unittest.main()

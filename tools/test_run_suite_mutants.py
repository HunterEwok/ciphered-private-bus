# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of tools/run_suite_mutants.py, tools/mutants.py, tools/reached_lines.py and
tools/measure_corpus_coverage.py, with shell scripts in place of the test programs and of the build."""

from __future__ import annotations

import contextlib
import dataclasses
import io
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import measure_corpus_coverage
import mutants
import process_groups
import run_suite_mutants
import run_tests
from mutants import CAUGHT, MISSED, NOT_BUILT, NOT_REACHED, SAME_LIBRARY, KnownTimes, Mutant, PatchError, Trials
from process_groups import Processes
from reached_lines import ReachedLines
from run_suite_mutants import Copy, FirstPass, Run, Test, Watch

FILE = "crates/cpb/src/lib.rs"
LINES_OF_THE_FILE = 20
SOURCE = "".join(f"line {number}\n" for number in range(1, LINES_OF_THE_FILE + 1))
PATCH = """--- crates/cpb/src/lib.rs
+++ replace two lines
@@ -1,3 +1,3 @@
 line 1
-line 2
+other 2
 line 3
@@ -17,4 +17,3 @@
 line 17
-line 18
 line 19
 line 20
"""
LINES = f"""SF:/work/checkout/{FILE}
DA:1,5
DA:2,0
DA:3,0
DA:4,1
end_of_record
SF:/registry/other/src/lib.rs
DA:1,9
end_of_record
"""
EXECUTABLE = 0o700
JOBS = 2
A_MOMENT = 0.1
SUITE, OTHER_SUITE = "suite", "other suite"


def mutant(name: str = "replace", first: int = 2, last: int = 2, version: str = "version") -> Mutant:
    return Mutant(name, FILE, PATCH, first, last, version)


class MutantsTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "trials.jsonl"

    def test_a_change_in_two_places_is_put_into_the_file(self) -> None:
        lines = mutants.patched(SOURCE, PATCH).splitlines()
        self.assertEqual(lines[:4], ["line 1", "other 2", "line 3", "line 4"])
        self.assertEqual(lines[-4:], ["line 16", "line 17", "line 19", "line 20"])

    def test_a_change_of_another_file_is_refused(self) -> None:
        with self.assertRaises(PatchError):
            mutants.patched(SOURCE.replace("line 18", "line eighteen"), PATCH)
        with self.assertRaises(PatchError):
            mutants.patched(SOURCE, "")

    def test_the_list_of_cargo_mutants_is_read(self) -> None:
        source = self.path.parent
        (source / FILE).parent.mkdir(parents=True)
        (source / FILE).write_text(SOURCE)
        span = {"start": {"line": 2, "column": 1}, "end": {"line": 4, "column": 2}}
        entry = {"name": "a change", "file": FILE, "diff": PATCH, "span": span, "genre": "FnValue"}
        (found,) = mutants.listed(json.dumps([entry]), source)
        self.assertEqual((found.name, found.file, found.first_line, found.last_line), ("a change", FILE, 2, 4))
        self.assertEqual(found.version, mutants.digest(SOURCE))

    def test_the_trials_are_kept_from_run_to_run(self) -> None:
        trials = Trials(self.path)
        trials.add(mutant("one"), MISSED, "", SUITE)
        trials.add(mutant("two"), CAUGHT, "a_test", SUITE)
        with self.path.open("a") as file:
            file.write('{"key": "half a li')
        again = Trials(self.path)
        self.assertEqual(again.of_mutants, trials.of_mutants)
        again.keep_only([mutant("two"), mutant("one", version="later version")])
        self.assertEqual([trial.name for trial in Trials(self.path).of_mutants.values()], ["two"])

    def test_new_mutants_come_first_and_the_same_tests_try_none_twice(self) -> None:
        trials = Trials(self.path)
        for name, outcome in (("caught", CAUGHT), ("missed late", MISSED), ("missed", NOT_REACHED)):
            trials.add(mutant(name), outcome, "", SUITE)
        listed = [mutant(name) for name in ("caught", "missed", "new", "missed late")]
        self.assertEqual([each.name for each in trials.in_order(listed, SUITE)], ["new"])
        ordered = [each.name for each in trials.in_order(listed, OTHER_SUITE)]
        self.assertEqual(ordered, ["new", "missed late", "missed", "caught"])

    def test_the_test_that_caught_a_mutant_last_is_named_first(self) -> None:
        trials = Trials(self.path)
        for name, test in (("one", "first"), ("two", "second"), ("three", "first"), ("four", "third")):
            trials.add(mutant(name), CAUGHT, test, SUITE)
        self.assertEqual(trials.killers(FILE), ["third", "first", "second"])
        self.assertEqual(trials.killers("crates/cpb/src/other.rs"), [])


class ReachedLinesTest(unittest.TestCase):
    def test_only_the_files_of_the_repository_count(self) -> None:
        lines = ReachedLines.read(LINES)
        self.assertEqual(lines.files, {FILE: {1: 5, 2: 0, 3: 0, 4: 1}})
        self.assertEqual(lines.said(), "50.00 % (2 of 4 lines)")
        self.assertEqual(lines.not_reached(), [f"{FILE}: 2 3"])

    def test_two_reports_are_put_together(self) -> None:
        other = ReachedLines({FILE: {2: 1, 5: 0}, "crates/cpb/src/other.rs": {1: 0}})
        both = ReachedLines.read(LINES).together_with(other)
        self.assertEqual(both.files[FILE], {1: 5, 2: 1, 3: 0, 4: 1, 5: 0})
        self.assertEqual(both.not_reached(), [f"{FILE}: 3 5", "crates/cpb/src/other.rs: 1"])

    def test_a_mutant_is_not_reached_only_if_the_report_says_so(self) -> None:
        lines = ReachedLines.read(LINES)
        self.assertFalse(mutants.is_reached(mutant(first=2, last=3), lines))
        self.assertTrue(mutants.is_reached(mutant(first=2, last=4), lines))
        self.assertTrue(mutants.is_reached(mutant(first=9, last=9), lines))

    def test_the_lines_of_targets_and_suite_are_told_apart_and_together(self) -> None:
        of_targets = {"messages": ReachedLines({FILE: {1: 0, 2: 1}}), "records": None}
        printed = io.StringIO()
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            for target in of_targets:
                (folder / "corpus" / target).mkdir(parents=True)
                (folder / "corpus" / target / "input").write_bytes(b"1")
            (folder / "lines.info").write_text(LINES)
            by_target = mock.patch.object(
                measure_corpus_coverage, "lines_of_target", side_effect=lambda target, *_: of_targets[target]
            )
            arguments = [f"{folder}/corpus", f"{folder}/out", f"--suite-lines={folder}/lines.info"]
            with by_target, contextlib.redirect_stdout(printed):
                self.assertEqual(measure_corpus_coverage.main(arguments), 1)
            self.assertEqual((folder / "out" / "not-reached.txt").read_text(), f"{FILE}: 3\n")
        said = printed.getvalue()
        self.assertIn("all targets: 50.00 % (1 of 2 lines)\nthe suite: 50.00 % (2 of 4 lines)", said)
        self.assertIn("the targets and the suite: 75.00 % (3 of 4 lines)", said)


class RunTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.copy = Copy(self.folder / "copy", JOBS, Processes())
        self.file = self.copy.source / FILE
        self.file.parent.mkdir(parents=True)
        self.file.write_text(SOURCE)
        self.copy.library.mkdir()
        # The library of these tests is the source itself, and "other 2" in it is what a test can notice.
        self.library = self.copy.library / run_suite_mutants.LIBRARY
        self.library.write_text(SOURCE)
        self.copy.unchanged = self.copy.hash()
        self.trials = Trials(self.folder / "trials.jsonl")
        builds = mock.patch.object(Copy, "build", self.build)
        builds.start()
        self.addCleanup(builds.stop)

    def build(self) -> bool:
        text = self.file.read_text()
        self.library.write_text(text)
        return "does not build" not in text

    def shell_test(self, name: str, script: str, seconds: float = 0) -> Test:
        path = self.folder / f"{name}.sh"
        path.write_text(f"#!/bin/sh\n{script}\n")
        path.chmod(EXECUTABLE)
        return Test(run_tests.Program(str(path), self.folder, "tests/packets.rs"), name, seconds)

    def go(self, waiting: list[Mutant], *tests: Test, seconds: float | None = None) -> Run:
        run = Run(self.trials, tests, SUITE, waiting)
        with contextlib.redirect_stdout(io.StringIO()), mock.patch.object(run_suite_mutants, "LOOK_SECONDS", A_MOMENT):
            run.go([self.copy], Watch(self.copy.processes, run.stopped, seconds))
        self.assertEqual(run.broken, [])
        return run

    def test_a_mutant_that_a_test_notices_is_caught_and_taken_back(self) -> None:
        passes = self.shell_test("passes", "exit 0")
        notices = self.shell_test("notices", f'! grep -q "other 2" "$LD_LIBRARY_PATH/{run_suite_mutants.LIBRARY}"')
        self.go([mutant()], passes, notices)
        (trial,) = self.trials.of_mutants.values()
        self.assertEqual((trial.outcome, trial.test, trial.suite), (CAUGHT, "notices", SUITE))
        self.assertEqual(self.file.read_text(), SOURCE)

    def test_each_outcome_is_told(self) -> None:
        changes = {
            MISSED: PATCH,
            NOT_BUILT: PATCH.replace("other 2", "does not build"),
            SAME_LIBRARY: PATCH.replace("other 2", "line 2").replace("-line 18", " line 18"),
        }
        waiting = [dataclasses.replace(mutant(outcome), patch=patch) for outcome, patch in changes.items()]
        run = self.go([*waiting], self.shell_test("passes", "exit 0"))
        self.assertEqual(
            {trial.name: trial.outcome for trial in self.trials.of_mutants.values()}, {m: m for m in changes}
        )
        self.assertIn("3 mutants done: 0 caught, 1 missed, 0 not reached, 1 the same library, 1 not built", run.said())

    def test_a_test_that_never_ends_catches_the_mutant(self) -> None:
        with mock.patch.object(run_suite_mutants, "LEAST_SECONDS", 1):
            self.go([mutant()], self.shell_test("hangs", "while :; do :; done", seconds=A_MOMENT))
        self.assertEqual([trial.test for trial in self.trials.with_outcome(CAUGHT)], ["hangs"])

    def test_a_test_that_waits_for_ever_catches_the_mutant(self) -> None:
        with mock.patch.object(process_groups, "LONGEST_WAIT", A_MOMENT):
            self.go([mutant()], self.shell_test("waits", "sleep 1000", seconds=A_MOMENT))
        self.assertEqual([trial.test for trial in self.trials.with_outcome(CAUGHT)], ["waits"])

    def test_a_mutant_that_the_end_of_the_time_interrupts_still_waits(self) -> None:
        run = self.go([mutant("one"), mutant("two")], self.shell_test("endless", "sleep 1000"), seconds=1)
        self.assertEqual([each.name for each in run.waiting], ["one", "two"])
        self.assertEqual(self.trials.of_mutants, {})
        self.assertEqual(self.file.read_text(), SOURCE)

    def test_the_tests_that_caught_mutants_of_the_file_run_first(self) -> None:
        self.trials.add(mutant("earlier"), CAUGHT, "slow", SUITE)
        tests = [self.shell_test(name, "exit 0", seconds) for name, seconds in (("slow", 9), ("long", 3), ("quick", 1))]
        run = Run(self.trials, tests, SUITE, [])
        self.assertEqual([test.name for test in run.ordered(mutant(), jobs=1)], ["slow", "quick", "long"])

    def test_a_long_test_starts_before_it_would_run_alone(self) -> None:
        tests = [self.shell_test(f"takes-{seconds}", "exit 0", seconds) for seconds in (1, 2, 3, 4, 10)]
        run = Run(self.trials, tests, SUITE, [])
        self.assertEqual([test.seconds for test in run.ordered(mutant(), jobs=1)], [1, 2, 3, 4, 10])
        self.assertEqual([test.seconds for test in run.ordered(mutant(), jobs=2)], [10, 1, 2, 4, 3])

    def test_a_mutant_that_no_test_reaches_is_not_tried(self) -> None:
        run = Run(self.trials, [], SUITE, [mutant("dead"), mutant("alive", first=4, last=4)])
        run.leave_out_what_no_test_reaches(ReachedLines.read(LINES))
        self.assertEqual([each.name for each in run.waiting], ["alive"])
        self.assertEqual([trial.name for trial in self.trials.with_outcome(NOT_REACHED)], ["dead"])

    def first_pass(
        self, *tests: Test, seconds: float | None = None, memory: int = 1024**5
    ) -> tuple[FirstPass, list[Test] | None, str]:
        """Runs the tests on the library as it is; gives the tests that pass, if all were run, and what was printed."""
        processes = Processes()
        copy = dataclasses.replace(self.copy, processes=processes)
        first = FirstPass([copy], KnownTimes(self.folder / "times.jsonl", SUITE), self.folder)
        watch = Watch(processes, threading.Event(), seconds, report_seconds=0, memory=memory)
        printed = io.StringIO()
        with (
            contextlib.redirect_stdout(printed),
            mock.patch.object(run_suite_mutants, "LOOK_SECONDS", A_MOMENT),
            mock.patch.object(run_suite_mutants, "list_tests", return_value=list(tests)),
        ):
            passed = run_suite_mutants.do_first_pass(first, JOBS, watch)
        return first, passed, printed.getvalue()

    def test_a_later_first_pass_runs_only_the_tests_that_are_not_known(self) -> None:
        runs = self.folder / "runs"
        tests = [
            self.shell_test(name, f"echo {name} >> {runs}; exit {status}") for name, status in (("a", 0), ("b", 1))
        ]
        for _ in range(2):
            _, passed, _ = self.first_pass(*tests)
            self.assertEqual([test.name for test in passed or []], ["a"])
        self.assertEqual(sorted(runs.read_text().split()), ["a", "b", "b"])
        self.assertEqual((self.folder / "failed-before.txt").read_text(), "b\n")

    def test_a_first_pass_ends_with_the_time_and_keeps_what_it_knows(self) -> None:
        tests = [self.shell_test("quick", "exit 0"), self.shell_test("endless", "sleep 1000")]
        first, passed, said = self.first_pass(*tests, seconds=1)
        self.assertIsNone(passed)
        self.assertEqual([key.split()[-1] for key in first.known.seconds], ["quick"])
        self.assertIn("alive 0 min: the library as it is: 1 of 2 tests done, 0 of them in earlier runs, 0 fail", said)
        self.assertIn("ended before the first mutant", said)
        self.assertEqual(KnownTimes(self.folder / "times.jsonl", SUITE).seconds, first.known.seconds)

    def test_a_first_pass_keeps_below_the_limit_of_memory(self) -> None:
        tests = [self.shell_test("quick", "exit 0"), self.shell_test("large", "sleep 1000")]
        first, passed, said = self.first_pass(*tests, memory=1)
        self.assertEqual(([test.name for test in passed or []], first.failed), (["quick"], ["large"]))
        self.assertIn("MEMORY: ", said)

    def test_a_first_build_that_needs_too_much_memory_starts_nothing(self) -> None:
        with (
            mock.patch.object(Copy, "build", side_effect=run_suite_mutants.NoMemoryError),
            self.assertRaisesRegex(run_suite_mutants.NotStartedError, "want of memory"),
        ):
            self.first_pass(self.shell_test("quick", "exit 0"))

    def test_the_times_of_another_library_are_forgotten(self) -> None:
        path = self.folder / "times.jsonl"
        KnownTimes(path, SUITE).add("a test", 1)
        with path.open("a") as file:
            file.write('["half a te')
        again = KnownTimes(path, SUITE)
        again.add("another", 2)
        self.assertEqual(KnownTimes(path, SUITE).seconds, {"a test": 1, "another": 2})
        other = KnownTimes(path, OTHER_SUITE)
        self.assertEqual((other.seconds, other.earlier), ({}, {"a test": 1, "another": 2}))

    def test_a_first_pass_starts_with_the_tests_once_long(self) -> None:
        runs = self.folder / "runs"
        tests = [self.shell_test(name, f"echo {name} >> {runs}") for name in ("quick", "long", "new")]
        earlier = KnownTimes(self.folder / "times.jsonl", OTHER_SUITE)
        for test, seconds in zip(tests, (1, 100), strict=False):
            earlier.add(test.key, seconds)
        with mock.patch(f"{__name__}.JOBS", 1):
            self.first_pass(*tests)
        self.assertEqual(runs.read_text().split(), ["new", "long", "quick"])


if __name__ == "__main__":
    unittest.main()

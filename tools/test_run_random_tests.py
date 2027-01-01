# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of tools/run_random_tests.py and tools/random_findings.py, with shell scripts in place of the test
programs and of cargo-fuzz."""

from __future__ import annotations

import contextlib
import io
import json
import os
import signal
import tempfile
import threading
import time
import unittest
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from unittest import mock

import random_counts
import random_findings
import random_shares
import run_fuzzers
import run_random_tests
import run_suite_fuzzers
import run_tests
from process_groups import StoppedError
from random_findings import Case, Findings
from run_random_tests import Run, SuiteFuzzer, Target

SEED = 7000
JOBS = 3
# A machine with much other work starts a program late: what a test waits for has this long to come about.
SECONDS_TO_WAIT = 600
LOOK_SECONDS = 0.02
NO_REPORT = 1000.0
# The rounds and the shares of two works whose rounds take the same time.
MUCH_SHARE = 9
# Which round of an `Interrupted` is stopped.
STOPPED_ROUND = 2
ROUNDS_BY_SHARES = 20
MUCH_MEMORY = 1024**5
EXECUTABLE = 0o700
INPUTS_OF_THE_TARGET = 12
FAILED_INPUT = 77
INPUTS_OF_A_PART = 300

PASSES = 'echo "$CPB_FUZZ_SEED" >> seeds.txt; echo "fuzz_a: 1000 of 1600 inputs" > "$CPB_FUZZ_PROGRESS"'
FAILS = """
echo "$CPB_FUZZ_SEED $CPB_FUZZ_SCHEDULE_SEED" >> seeds.txt
echo '{"test":"t","section":"format 7.4","expected":"e","observed":"fine","outcome":"passed"}' >> "$CPB_RESULTS_LOG"
observed="CPB_FUZZ_SCHEDULE_SEED=5: step $$"
echo '{"test":"t","section":"format 7.4","expected":"e","observed":"'$observed'","outcome":"failed"}' \\
    >> "$CPB_RESULTS_LOG"
echo what the test printed
exit 101
"""
CRASHES = "echo the last words; kill -SEGV $$"
GIVES_AND_SLEEPS = 'echo "fuzz_a: 1000 of 1600 inputs" > "$CPB_FUZZ_PROGRESS"; echo >> given.txt; sleep 1000'
# As tests/conformance/src/tally.rs writes the counts: a round that is stopped leaves those written before, or none.
COUNTS = """
echo "$CPB_CONFORMANCE_ONLY_SUITE $CPB_FUZZ_INPUTS" >> suites.txt
unfinished="${CPB_FUZZ_TALLY%.json}.unfinished"
echo '{"test":"t","lives":2,"situations":{"seldom":1,"never":0},"standings":{"Equal":1}}' > "$unfinished"
mv "$unfinished" "$CPB_FUZZ_TALLY"
"""
FAILS_AND_GOES_ON = (
    COUNTS
    + """
echo '{"observed":"CPB_FUZZ_SCHEDULE_SEED=5: lost","outcome":"failed"}' >> "$CPB_RESULTS_LOG"
echo >> given.txt
sleep 1000
"""
)
BEGINS_TO_COUNT = """
printf '{"test":"t","li' > "${CPB_FUZZ_TALLY%.json}.unfinished"
echo >> given.txt
sleep 1000
"""
SLEEPS = "sleep 1000 & echo $! >> children.txt; wait"
FINDS_AN_INPUT = """
for option; do case $option in -artifact_prefix=*) echo input > "${option#-artifact_prefix=}crash-01";; esac; done
echo "stat::number_of_executed_units: 12"
echo "SUMMARY: AddressSanitizer: heap-buffer-overflow at 0x1234"
exit 77
"""


def comes_about(condition: Callable[[], bool]) -> bool:
    """Waits until something holds; false if it does not in SECONDS_TO_WAIT."""
    end = time.monotonic() + SECONDS_TO_WAIT
    while not condition():
        if time.monotonic() >= end:
            return False
        time.sleep(LOOK_SECONDS)
    return True


class Clock:
    """A clock that goes on only when a test says so."""

    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now


@dataclass
class Timed(run_random_tests.Work):
    """A work whose rounds take one second each of its own clock."""

    clock: Clock = field(default_factory=Clock)

    def play(self, number: int, run: Run, folder: Path) -> tuple[int, list[Case]]:
        del number, run, folder
        self.clock.now += 1
        return 1, []


@dataclass
class Interrupted(run_random_tests.Work):
    """A work whose second round is stopped while the first goes on; the first ends after a third."""

    numbers: list[int] = field(default_factory=list)

    def inputs_so_far(self, folder: Path) -> int:
        del folder
        return 0

    def play(self, number: int, run: Run, folder: Path) -> tuple[int, list[Case]]:
        del folder
        self.numbers.append(number)
        if len(self.numbers) == 1:
            with contextlib.suppress(StoppedError):
                run.play_round()
            run.play_round()
        elif len(self.numbers) == STOPPED_ROUND:
            raise StoppedError
        return 1, []


class WatchedLock:
    """A lock that calls `then` each time it is given back, as another job may take it then."""

    def __init__(self, then: Callable[[], None]) -> None:
        self.then = then

    def __enter__(self) -> None:
        return

    def __exit__(self, *_: object) -> None:
        self.then()


def is_alive(process: int) -> bool:
    try:
        state = Path(f"/proc/{process}/stat").read_text().rpartition(")")[2].split()[0]
    except OSError:
        return False
    return state != "Z"


class RunTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def fuzzer(self, name: str, script: str) -> SuiteFuzzer:
        path = self.folder / f"{name}.sh"
        path.write_text(f"#!/bin/sh\n{script}\n")
        path.chmod(EXECUTABLE)
        program = run_tests.Program(str(path), self.folder, "tests/fuzz_inputs.rs")
        return SuiteFuzzer(name=name, suite=run_tests.CORE_SUITE, program=program)

    def in_a_suite(self, script: str) -> SuiteFuzzer:
        """A run of a group in one cipher suite."""
        fuzzer = self.fuzzer("fuzz_a", script)
        fuzzer.part = random_shares.Part("0x0002", 1, INPUTS_OF_A_PART)
        fuzzer.name = "fuzz_a 0x0002"
        return fuzzer

    def run_of(self, *works: run_random_tests.Work) -> Run:
        return Run(works, SEED, self.folder, self.folder / "corpus", Findings(self.folder / "findings"))

    def go(self, run: Run, until: Callable[[], bool], memory: int = MUCH_MEMORY, report: float = NO_REPORT) -> str:
        """Lets the run go until something holds, then stops it; gives what it printed."""
        came_about = []

        def stop() -> None:
            came_about.append(comes_about(lambda: run.stopped.is_set() or until()))
            run.stopped.set()

        stopper, printed = threading.Thread(target=stop), io.StringIO()
        with contextlib.redirect_stdout(printed), mock.patch.object(run_random_tests, "MEMORY_SECONDS", LOOK_SECONDS):
            stopper.start()
            run.go(JOBS, report, memory)
        stopper.join()
        self.assertEqual(run.broken, [])
        self.assertEqual(came_about, [True])
        return printed.getvalue()

    def lines(self, name: str) -> list[str]:
        path = self.folder / name
        return path.read_text().splitlines() if path.exists() else []

    def test_every_round_has_a_seed_of_its_own(self) -> None:
        fuzzer = self.fuzzer("fuzz_a", PASSES)
        run = self.run_of(fuzzer)
        self.go(run, lambda: fuzzer.rounds > 2 * JOBS)
        seeds = self.lines("seeds.txt")
        self.assertGreater(len(seeds), 2 * JOBS)
        self.assertEqual(len(set(seeds)), len(seeds))
        # A round that is stopped just before its end has given its inputs too.
        self.assertIn(fuzzer.inputs, range(1000 * fuzzer.rounds, 1000 * (fuzzer.rounds + JOBS) + 1))
        self.assertEqual(run.findings.count(), "0 findings of 0 kinds")
        self.assertEqual(run.summary().splitlines()[-1], "no findings")

    def test_a_run_with_the_same_seed_gives_the_same_rounds(self) -> None:
        for _ in range(2):
            fuzzer = self.fuzzer("fuzz_a", PASSES)
            self.go(self.run_of(fuzzer), lambda fuzzer=fuzzer: fuzzer.rounds > JOBS)
        seeds = self.lines("seeds.txt")
        self.assertGreaterEqual(len(seeds) - len(set(seeds)), JOBS)

    def test_a_finding_is_kept_and_the_run_goes_on(self) -> None:
        failing, passing = self.fuzzer("fuzz_bad", FAILS), self.fuzzer("fuzz_good", PASSES)
        run = self.run_of(failing, passing)
        enough = random_findings.CASES_KEPT + 1
        kind = self.folder / "findings" / "kind-1"

        def is_over() -> bool:
            repeated = len(list(kind.glob("*/again.txt")))
            return min(failing.rounds, passing.rounds) > enough and repeated == random_findings.CASES_KEPT

        printed = self.go(run, is_over)
        self.assertEqual(len(run.findings.kinds), 1)
        self.assertEqual(printed.count("FINDING, kind 1: fuzz_bad: CPB_FUZZ_SCHEDULE_SEED=5: step"), 1)
        self.assertEqual(len(list(kind.iterdir())), random_findings.CASES_KEPT)
        case = kind / random_findings.FIRST_CASE
        found = (case / "finding.txt").read_text()
        self.assertIn("section: format 7.4\n", found)
        self.assertIn(
            "to repeat it: CPB_FUZZ_SCHEDULE_SEED=5 python3 tools/run_tests.py --suite core --filter fuzz_bad\n", found
        )
        self.assertIn("what the test printed", (case / "output.txt").read_text())
        again = (case / "again.txt").read_text()
        self.assertIn("The same inputs failed again.", again)
        self.assertNotIn("fine", again)
        # The second run gets the seed of the schedule and not that of the round.
        self.assertIn(" 5", self.lines("seeds.txt"))
        self.assertIn("kind 1, cases ", self.lines("findings/kinds.txt")[0])
        self.assertIn("kind 1, cases ", run.summary())
        (told,) = json.loads((self.folder / "findings" / random_findings.KINDS_FILE).read_text())
        self.assertEqual(told["cases"], run.findings.kinds[next(iter(run.findings.kinds))].cases)

    def test_a_program_that_crashes_is_a_finding(self) -> None:
        fuzzer = self.fuzzer("fuzz_crash", CRASHES)
        run = self.run_of(fuzzer)
        self.go(run, lambda: fuzzer.rounds > 0)
        found = (self.folder / "findings" / "kind-1" / random_findings.FIRST_CASE / "finding.txt").read_text()
        self.assertIn(
            f"no failed check: ended with status -{int(signal.SIGSEGV)}, the last line of the output: the last words",
            found,
        )
        self.assertRegex(found, r"to repeat it: CPB_FUZZ_SEED=\d+ CPB_FUZZ_INPUTS=1600 python3")

    def test_a_stop_ends_every_process_and_is_no_finding(self) -> None:
        run = self.run_of(self.fuzzer("fuzz_slow", SLEEPS))
        self.go(run, lambda: len(self.lines("children.txt")) == JOBS)
        children = [int(line) for line in self.lines("children.txt")]
        self.assertEqual(len(children), JOBS)
        self.assertTrue(comes_about(lambda: not any(is_alive(child) for child in children)))
        self.assertEqual(run.findings.kinds, {})

    def test_the_largest_process_ends_above_the_memory_limit(self) -> None:
        fuzzer = self.fuzzer("fuzz_large", SLEEPS)
        run = self.run_of(fuzzer)
        printed = self.go(run, lambda: bool(run.findings.kinds), memory=0)
        self.assertIn("MEMORY: the runs held ", printed)
        self.assertIn("held the most memory", self.lines("findings/kinds.txt")[0])

    def test_a_line_says_how_far_the_run_is(self) -> None:
        run = self.run_of(self.fuzzer("fuzz_slow", SLEEPS))
        report, begun = run.report, []

        def noted_report() -> None:
            begun.append(len(self.lines("children.txt")))
            report()

        with mock.patch.object(run, "report", noted_report):
            printed = self.go(run, lambda: JOBS in begun, report=LOOK_SECONDS)
        self.assertRegex(printed, r"alive \d+ min: 0 rounds done, 0 inputs given, 0 findings of 0 kinds")
        self.assertRegex(printed, rf"now {JOBS} rounds of 1 fuzzers, the longest fuzz_slow, \d+ s")

    def test_the_inputs_of_a_round_that_is_stopped_are_counted(self) -> None:
        fuzzer = self.fuzzer("fuzz_slow", GIVES_AND_SLEEPS)
        run = self.run_of(fuzzer)

        def all_have_given() -> bool:
            if len(self.lines("given.txt")) < JOBS:
                return False
            run.report()
            return True

        printed = self.go(run, all_have_given)
        self.assertIn(f"0 rounds done, {1000 * JOBS} inputs given, 0 findings", printed)
        self.assertEqual((fuzzer.rounds, fuzzer.inputs), (0, 1000 * JOBS))

    def test_a_target_that_fails_leaves_its_input(self) -> None:
        script = self.fuzzer("cargo-fuzz", FINDS_AN_INPUT).program
        target = Target(name=run_fuzzers.MESSAGES)
        run = self.run_of(target)
        with mock.patch.object(run_fuzzers, "cargo_fuzz", lambda *options: [script.path, *options]):
            self.go(run, lambda: target.rounds > 0)
        case = self.folder / "findings" / "kind-1" / random_findings.FIRST_CASE
        self.assertEqual((case / "crash-01").read_text(), "input\n")
        self.assertIn("messages crash-01\n", (case / "finding.txt").read_text())
        self.assertIn("SUMMARY: AddressSanitizer", (case / "finding.txt").read_text())
        self.assertEqual(target.inputs, INPUTS_OF_THE_TARGET * target.rounds)

    def test_the_time_goes_by_the_shares(self) -> None:
        clock = Clock()
        much, little = Timed("much", MUCH_SHARE, clock=clock), Timed("little", clock=clock)
        run = self.run_of(much, little)
        with mock.patch.object(run_random_tests, "time", clock):
            for _ in range(ROUNDS_BY_SHARES):
                run.play_round()
        self.assertEqual((much.rounds, little.rounds), (MUCH_SHARE * 2, 2))

    def test_no_two_rounds_have_one_number(self) -> None:
        """Whenever a job gives the lock back another may begin a round: its number is one no round had."""
        clock = Clock()
        work, begun = Timed("fuzz_a", clock=clock), set()
        run = self.run_of(work)

        def note() -> None:
            begun.update(work.started)
            self.assertNotIn(work.next_number, begun)

        run.lock = WatchedLock(note)
        with mock.patch.object(run_random_tests, "time", clock):
            for _ in range(JOBS):
                run.play_round()
        self.assertEqual(begun, set(range(JOBS)))

    def test_a_round_after_a_stopped_one_has_a_number_of_its_own(self) -> None:
        """Beside the first round another is stopped, and a job that had not seen the stop begins one more."""
        work = Interrupted("fuzz_a")
        self.run_of(work).play_round()
        self.assertEqual(work.numbers, [0, 1, 2])

    def test_a_round_in_one_suite_says_so_and_is_repeated_there(self) -> None:
        fuzzer = self.in_a_suite(COUNTS + FAILS)
        run = self.run_of(fuzzer)
        self.go(run, lambda: fuzzer.rounds > 0)
        self.assertIn(f"0x0002 {INPUTS_OF_A_PART}", self.lines("suites.txt"))
        found = (self.folder / "findings" / "kind-1" / random_findings.FIRST_CASE / "finding.txt").read_text()
        self.assertIn(
            "to repeat it: CPB_CONFORMANCE_ONLY_SUITE=0x0002 CPB_FUZZ_SCHEDULE_SEED=5 "
            "python3 tools/run_tests.py --suite core --filter fuzz_a\n",
            found,
        )
        # A round that is stopped after its check failed leaves a finding too.
        self.assertIn(run.findings.of_test("fuzz_a"), range(fuzzer.rounds, fuzzer.rounds + JOBS + 1))

    def test_a_group_of_several_builds_is_repeated_with_them(self) -> None:
        fuzzer = self.in_a_suite("")
        with mock.patch.dict(os.environ, {run_random_tests.MEMBER_LIBRARIES_VARIABLE: "a/lib:b/lib"}):
            told = fuzzer.command({"CPB_FUZZ_SCHEDULE_SEED": "5"})
        self.assertTrue(told.startswith("CPB_MEMBER_LIBRARIES=a/lib:b/lib CPB_FUZZ_SCHEDULE_SEED=5 python3 "), told)

    def test_the_counts_of_the_rounds_become_one(self) -> None:
        fuzzer = self.in_a_suite(COUNTS)
        self.go(self.run_of(fuzzer), lambda: fuzzer.rounds > JOBS)
        times = fuzzer.counts["lives"] // 2
        self.assertGreaterEqual(times, fuzzer.rounds)
        self.assertEqual(fuzzer.counts["situations"], {"seldom": times, "never": 0})
        self.assertEqual(fuzzer.counts["standings"], {"Equal": times})
        self.assertEqual(fuzzer.counts[random_counts.NEVER], ["never"])

    def test_a_round_that_is_stopped_leaves_its_counts_and_its_findings(self) -> None:
        fuzzer = self.in_a_suite(FAILS_AND_GOES_ON)
        run = self.run_of(fuzzer)
        self.go(run, lambda: len(self.lines("given.txt")) == JOBS)
        self.assertEqual((fuzzer.rounds, fuzzer.counts["lives"]), (0, 2 * JOBS))
        self.assertEqual(run.findings.count(), f"{JOBS} findings of 1 kinds")
        case = self.folder / "findings" / "kind-1" / random_findings.FIRST_CASE
        self.assertIn("CPB_FUZZ_SCHEDULE_SEED=5 python3", (case / "finding.txt").read_text())

    def test_a_round_stopped_while_it_writes_counts_leaves_those_before(self) -> None:
        for before, lives in (("", None), (COUNTS, 2 * JOBS)):
            with self.subTest(before=before):
                (self.folder / "given.txt").unlink(missing_ok=True)
                fuzzer = self.in_a_suite(before + BEGINS_TO_COUNT)
                self.go(self.run_of(fuzzer), lambda: len(self.lines("given.txt")) == JOBS)
                self.assertEqual((fuzzer.rounds, fuzzer.counts.get("lives")), (0, lives))


class SharesTest(unittest.TestCase):
    SUITES = ("0x0001", "0x0002", "0x0003")

    def test_the_shares_are_parts_of_a_hundred(self) -> None:
        of_groups = random_shares.RUNS_OF_A_GROUP.values()
        self.assertEqual(sum(of_groups) + random_shares.OTHER_FUZZERS + random_shares.TARGETS, 100)

    def test_the_fastest_suite_gets_half_of_a_run_of_a_group(self) -> None:
        test, whole = next(iter(random_shares.RUNS_OF_A_GROUP.items()))
        shares = {part.suite: part.share for part in random_shares.by_suite(test, list(self.SUITES))}
        self.assertEqual(shares, {"0x0001": whole / 2, "0x0002": whole / 4, "0x0003": whole / 4})
        for suites in (self.SUITES[:1], self.SUITES[1:]):
            parts = random_shares.by_suite(test, list(suites))
            self.assertEqual(([part.suite for part in parts], sum(part.share for part in parts)), ([*suites], whole))
        self.assertEqual(random_shares.by_suite("fuzz_group_copies", list(self.SUITES)), [])

    def test_every_suite_of_a_run_of_a_group_is_a_work_of_its_own(self) -> None:
        program = run_tests.Program("/bin/true", Path("/"), "tests/fuzz_lives.rs")
        fuzzers = [
            run_suite_fuzzers.Fuzzer(run_tests.CORE_SUITE, program, test)
            for test in ("fuzz_lives_of_a_group", "fuzz_a", "fuzz_b")
        ]
        with (
            mock.patch.object(run_tests, "SUITES", {run_tests.CORE_SUITE: ()}),
            mock.patch.object(run_tests, "supported_cipher_suites", return_value=list(self.SUITES)),
            mock.patch.object(run_suite_fuzzers, "fuzzers_of", return_value=fuzzers),
        ):
            works = run_random_tests.suite_works() or []
        names = [f"fuzz_lives_of_a_group {suite}" for suite in self.SUITES]
        self.assertEqual([work.name for work in works], [*names, "fuzz_a", "fuzz_b"])
        self.assertEqual([work.share for work in works][-2:], [random_shares.OTHER_FUZZERS / 2] * 2)
        works[0].started[0] = 1
        self.assertEqual([work.started for work in works[1:]], [{}] * (len(works) - 1))


class MainTest(unittest.TestCase):
    def status(self, works: list[run_random_tests.Work] | None) -> tuple[int, str]:
        """The status and the output of a run that is interrupted once a round is over, if one ever is."""
        printed, is_over = io.StringIO(), threading.Event()
        earlier = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)}
        self.addCleanup(lambda: [signal.signal(number, handler) for number, handler in earlier.items()])
        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch.object(run_random_tests, "suite_works", return_value=works),
            mock.patch.dict(os.environ, {run_random_tests.LIBRARY_VARIABLE: "/library"}),
            contextlib.redirect_stdout(printed),
        ):

            def interrupt() -> None:
                comes_about(lambda: is_over.is_set() or any(work.rounds for work in works or ()))
                if not is_over.is_set():
                    os.kill(os.getpid(), signal.SIGINT)

            interrupting = threading.Thread(target=interrupt)
            interrupting.start()
            status = run_random_tests.main([folder, "--without-targets", "--jobs=1", f"--seed={SEED}"])
            is_over.set()
            interrupting.join()
        return status, printed.getvalue()

    def fuzzer(self, command: str) -> SuiteFuzzer:
        return SuiteFuzzer(name="fuzz_a", program=run_tests.Program(command, Path("/"), "tests/fuzz_inputs.rs"))

    def test_the_status_says_whether_something_was_found(self) -> None:
        status, printed = self.status([self.fuzzer("/bin/true")])
        self.assertEqual(status, run_random_tests.NOTHING_FOUND)
        self.assertIn(f"seed {SEED}, 1 rounds side by side of 1 fuzzers", printed)
        self.assertTrue(printed.endswith("no findings\n"))
        self.assertEqual(self.status([self.fuzzer("/bin/false")])[0], run_random_tests.FOUND)

    def test_a_suite_that_does_not_build_starts_nothing(self) -> None:
        self.assertEqual(self.status(None), (run_random_tests.NOT_STARTED, ""))

    def test_a_job_that_breaks_ends_the_run(self) -> None:
        with mock.patch.object(threading, "excepthook"):
            status, printed = self.status([self.fuzzer("/no/such/program")])
        self.assertEqual(status, run_random_tests.NOT_STARTED)
        self.assertIn("the run ended by itself: FileNotFoundError", printed)


class FindingsTest(unittest.TestCase):
    def kind(self, observed: str, expected: str = "") -> tuple[str, ...]:
        return Case("fuzz_a", {"expected": expected, "observed": observed}, "", "").kind()

    def test_findings_that_differ_in_numbers_are_one_kind(self) -> None:
        self.assertEqual(self.kind("suite 0x0001, step 5: lost"), self.kind("suite 0x000A, step 17: lost"))
        self.assertNotEqual(self.kind("step 5: lost"), self.kind("step 5: found"))

    def test_the_changes_of_an_input_and_the_state_do_not_make_a_kind(self) -> None:
        first = "CPB_FUZZ_SEED=7 CPB_FUZZ_INPUTS=2: suite 0x0001, "
        other = "CPB_FUZZ_SEED=9 CPB_FUZZ_INPUTS=5: suite 0x0002, "
        in_one_state = self.kind(f"{first}Host, input 1 (message 3 changed by [FlipBit]): OK")
        self.assertEqual(
            self.kind(f"{other}New device, input 4 (message 8 changed by [Splice, Insert]): OK"), in_one_state
        )
        self.assertNotEqual(self.kind(f"{first}Host, input 1 (message 3 changed by [FlipBit]): lost"), in_one_state)
        self.assertNotEqual(self.kind(f"{first}Host, input 1 (the answer changed by [FlipBit]): OK"), in_one_state)
        self.assertEqual(
            self.kind(f"{first}Host, input 1 (record of kind 2, 9 bytes, changed by [Remove]): OK"),
            self.kind(f"{other}Group member, input 4 (record of kind 5, 0 bytes, changed by []): OK"),
        )

    def test_the_moves_of_a_life_do_not_make_a_kind(self) -> None:
        life = "CPB_FUZZ_SCHEDULE_SEED=7: life in suite 0x0001 with a {} host and the moves [{}], step 4 (Send): lost"
        self.assertEqual(self.kind(life.format("core", "Send, Close")), self.kind(life.format("captured", "Copy")))

    def test_what_was_expected_tells_kinds_apart(self) -> None:
        self.assertNotEqual(self.kind("lost", "it arrives"), self.kind("lost", "it is kept"))
        self.assertEqual(self.kind("lost", "within 5 seconds"), self.kind("lost", "within 9 seconds"))

    def test_a_check_that_another_line_tells_too_is_counted_once(self) -> None:
        alone = {"observed": 'device 1 has "a"\nand no more; rules of the interface broken: one'}
        found = '["step 2: observed: device 1 has \\"a\\"\\nand no more"]'
        schedule = {"observed": f"CPB_FUZZ_SCHEDULE_SEED=5: 9 steps; findings: {found}"}
        self.assertEqual(random_findings.without_repeats([alone, schedule]), [schedule])
        self.assertEqual(random_findings.without_repeats([alone]), [alone])
        other = {"observed": "device 2 is lost"}
        self.assertEqual(random_findings.without_repeats([other, schedule]), [other, schedule])
        self.assertEqual(random_findings.without_repeats([schedule, schedule]), [schedule, schedule])

    def test_the_place_of_a_panic_is_its_kind(self) -> None:
        self.assertEqual(
            self.kind("panicked at src/a.rs:5:1:\nindex 7"), self.kind("panicked at src/a.rs:5:1:\nindex 9")
        )
        self.assertNotEqual(self.kind("panicked at src/a.rs:5:1:"), self.kind("panicked at src/a.rs:6:1:"))

    def test_the_calls_of_a_line_are_its_kind_and_not_how_many_there_are(self) -> None:
        one, other = "Device(1): cpb_core_receive returned CPB_A", "Device(0): cpb_core_start returned CPB_B"
        self.assertEqual(self.kind(f"{one}, {other}, {one}"), self.kind(f"{other}, {one}"))
        self.assertNotEqual(self.kind(one), self.kind(other))

    def test_the_variables_that_repeat_a_finding_are_read(self) -> None:
        for observed, expected in (
            ("CPB_FUZZ_SCHEDULE_SEED=17: schedule in suite 0x0001", {"CPB_FUZZ_SCHEDULE_SEED": "17"}),
            ("CPB_FUZZ_SEED=7 CPB_FUZZ_INPUTS=42 a record", {"CPB_FUZZ_SEED": "7", "CPB_FUZZ_INPUTS": "42"}),
            ("a record of CPB_FUZZ_SEED=7 ", {}),
        ):
            self.assertEqual(random_findings.variables_in(observed), expected, observed)

    def test_the_inputs_of_every_part_are_counted(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "progress.txt"
            self.assertEqual(random_findings.inputs_given(path), 0)
            path.touch()
            self.assertEqual(random_findings.inputs_given(path), 0)
            given = (1000, 1600, 1000, 1600, 1000)
            in_all = sum(given[1::2]) + given[-1]
            path.write_text("".join(f"a::fuzz_a: {count} of 1600 inputs\n" for count in given))
            self.assertEqual(random_findings.inputs_given(path), in_all)

    def test_the_inputs_of_a_target_are_read_as_it_goes(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "output.txt"
            self.assertEqual(random_findings.inputs_of_a_target(path), 0)
            path.write_text(f"INFO: a\n#2\tINITED cov: 5\n#{INPUTS_OF_THE_TARGET}\tpulse  cov: 5\n")
            self.assertEqual(random_findings.inputs_of_a_target(path), INPUTS_OF_THE_TARGET)

    def test_half_a_result_line_is_passed_over(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "results.jsonl"
            self.assertEqual(random_findings.failed_checks(path), [])
            path.write_text('{"outcome":"failed"}\n{"outcome":"passed"}\n{"outcome":"fai')
            self.assertEqual(random_findings.failed_checks(path), [{"outcome": "failed"}])

    def test_a_program_says_why_it_failed(self) -> None:
        panic = "INFO: a\nthread 'main' panicked at src/lib.rs:5:\nindex out of bounds\nSUMMARY: libFuzzer: signal"
        self.assertEqual(
            random_findings.failure_in(panic, FAILED_INPUT),
            "thread 'main' panicked at src/lib.rs:5:\nindex out of bounds",
        )
        self.assertEqual(random_findings.failure_in('a\nError: "lost"\n\nb\n', 1), 'Error: "lost"')
        self.assertEqual(random_findings.failure_in("a\n \n", 1), "ended with status 1, the last line of the output: a")


if __name__ == "__main__":
    unittest.main()

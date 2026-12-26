# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of tools/run_suite_fuzzers.py."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from unittest import mock

import run_suite_fuzzers
import run_tests

SEED = 7000
PROGRAM = run_tests.Program("/target/program", Path("/work"), "tests/fuzz_inputs.rs")
QUICK, SLOW = "fuzz_quick", "fuzz_slow"
SECONDS_OF_A_ROUND = {QUICK: 10, SLOW: 40}
SECONDS_OF_THE_RUN = 200
TOO_FEW_SECONDS = 1
# A round of 1600 inputs plays them in schedules of 100.
SCHEDULES_OF_A_ROUND = 16
MANY = 1000


def seeds_of(test: str, rounds: int) -> list[int]:
    return [run_suite_fuzzers.seed_of_round(SEED, test, number) for number in range(rounds)]


@dataclass
class Runner:
    """Stands in for the test programs and for the clock: each round takes the time of its fuzzer."""

    failing_seed: int | None = None
    now: float = 0
    rounds: list[tuple[str, str]] = field(default_factory=list)

    def run(self, _: run_tests.Program, test: str, variables: dict[str, str]) -> tuple[int, str]:
        self.now += SECONDS_OF_A_ROUND[test]
        seed = variables[run_suite_fuzzers.SEED_VARIABLE]
        self.rounds.append((test, seed))
        failed = test == QUICK and seed == str(self.failing_seed)
        return (run_tests.SOME_FAILED if failed else run_tests.ALL_PASSED), f"what {test} printed"

    def seeds(self, test: str) -> list[int]:
        return [int(seed) for name, seed in self.rounds if name == test]


def fuzzers() -> list[run_suite_fuzzers.Fuzzer]:
    return [run_suite_fuzzers.Fuzzer(run_tests.CORE_SUITE, PROGRAM, test) for test in (QUICK, SLOW)]


def ran(runner: Runner, seconds: int) -> tuple[list[run_suite_fuzzers.Fuzzer], str]:
    """Runs both fuzzers in one thread; gives them and what was printed."""
    chosen, printed = fuzzers(), io.StringIO()
    with mock.patch.object(run_tests, "run", runner.run), contextlib.redirect_stdout(printed):
        run_suite_fuzzers.Rounds(chosen, SEED, seconds, clock=lambda: runner.now).run(jobs=1)
    return chosen, printed.getvalue()


class RoundsTest(unittest.TestCase):
    def test_a_slow_fuzzer_gets_as_much_time_as_a_quick_one(self) -> None:
        quick, slow = ran(Runner(), SECONDS_OF_THE_RUN)[0]
        self.assertLessEqual(abs(quick.seconds - slow.seconds), SECONDS_OF_A_ROUND[SLOW])
        self.assertGreater(quick.rounds, slow.rounds)

    def test_no_round_ends_after_the_time_of_the_run(self) -> None:
        runner = Runner()
        ran(runner, SECONDS_OF_THE_RUN)
        self.assertEqual(runner.now, SECONDS_OF_THE_RUN)

    def test_each_fuzzer_runs_once_in_the_shortest_run(self) -> None:
        runner = Runner()
        ran(runner, TOO_FEW_SECONDS)
        self.assertEqual(sorted(runner.rounds), [(test, str(*seeds_of(test, 1))) for test in (QUICK, SLOW)])

    def test_each_round_of_a_fuzzer_has_another_seed(self) -> None:
        runner = Runner()
        quick, _ = ran(runner, SECONDS_OF_THE_RUN)[0]
        self.assertEqual(runner.seeds(QUICK), seeds_of(QUICK, quick.rounds))

    def test_no_schedule_is_played_in_two_rounds(self) -> None:
        # The seed of a schedule is that of its round with the number of the schedule in its last bits.
        rounds = [{seed ^ schedule for schedule in range(SCHEDULES_OF_A_ROUND)} for seed in seeds_of(QUICK, MANY)]
        self.assertEqual(len(set().union(*rounds)), SCHEDULES_OF_A_ROUND * MANY)

    def test_a_fuzzer_ends_at_its_failure_and_the_others_go_on(self) -> None:
        passing, failing = seeds_of(QUICK, 2)
        runner = Runner(failing_seed=failing)
        (quick, slow), printed = ran(runner, SECONDS_OF_THE_RUN)
        self.assertEqual(quick.failed_with, failing)
        self.assertEqual(runner.seeds(QUICK), [passing, failing])
        self.assertIsNone(slow.failed_with)
        self.assertGreater(slow.rounds, 1)
        self.assertIn(f"what {QUICK} printed", printed)
        self.assertNotIn(f"what {SLOW} printed", printed)


class SummaryTest(unittest.TestCase):
    def test_a_failure_comes_with_the_command_that_repeats_it(self) -> None:
        (seed,) = seeds_of(QUICK, 1)
        text = run_suite_fuzzers.summary(ran(Runner(failing_seed=seed), SECONDS_OF_THE_RUN)[0])
        inputs = run_suite_fuzzers.INPUTS_FOR_EVERY_SUITE
        self.assertIn(
            f"    CPB_FUZZ_SEED={seed} CPB_FUZZ_INPUTS={inputs} "
            f"python3 tools/run_tests.py --suite core --filter {QUICK}\n",
            text,
        )
        self.assertEqual(text.count("To repeat it"), 1)


class MainTest(unittest.TestCase):
    def status(self, runner: Runner, found: list[run_suite_fuzzers.Fuzzer] | None, *options: str) -> int:
        with (
            mock.patch.object(run_tests, "run", runner.run),
            mock.patch.object(run_tests, "SUITES", {run_tests.CORE_SUITE: ()}),
            mock.patch.object(run_suite_fuzzers, "fuzzers_of", return_value=found),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            return run_suite_fuzzers.main(["0", str(SEED), "--jobs=1", *options])

    def test_the_status_says_whether_a_fuzzer_failed(self) -> None:
        self.assertEqual(self.status(Runner(), fuzzers()), 0)
        self.assertEqual(self.status(Runner(failing_seed=seeds_of(QUICK, 1)[0]), fuzzers()), 1)

    def test_a_suite_without_fuzzers_fails_the_run(self) -> None:
        self.assertEqual(self.status(Runner(), []), 1)
        self.assertEqual(self.status(Runner(), None), 1)

    def test_the_table_is_added_to_the_summary(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "summary.md"
            path.write_text("before\n", encoding="utf-8")
            self.status(Runner(), fuzzers(), f"--summary={path}")
            text = path.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("before\n"))
        self.assertIn(f"| `{QUICK}` | 1 |", text)


class FuzzersTest(unittest.TestCase):
    def test_the_random_runs_of_the_protocols_are_fuzzers(self) -> None:
        tests = [QUICK, run_suite_fuzzers.RANDOM_RUNS, "a_group_starts"]
        with (
            mock.patch.object(run_tests, "build", return_value=[PROGRAM]),
            mock.patch.object(run_tests, "tests_of", return_value=tests),
        ):
            found = run_suite_fuzzers.fuzzers_of(run_tests.CORE_SUITE)
        self.assertEqual([fuzzer.test for fuzzer in found or []], tests[:-1])

    def test_the_named_tests_are_in_the_suites(self) -> None:
        sources = "\n".join(path.read_text(encoding="utf-8") for path in run_tests.TESTS.glob("*/tests/*.rs"))
        self.assertIn(f"fn {run_suite_fuzzers.RANDOM_RUNS}()", sources)
        self.assertIn(f"fn {run_suite_fuzzers.FUZZER}", sources)


if __name__ == "__main__":
    unittest.main()

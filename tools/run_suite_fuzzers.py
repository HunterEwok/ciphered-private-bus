#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Runs the fuzzers of the conformance workspace for a set time, with inputs no run before had.

    CPB_LIBRARY_DIR=DIR python3 tools/run_suite_fuzzers.py SECONDS SEED [--jobs NUMBER] [--summary FILE]

SECONDS is how long the fuzzers run, all together; it does not count the build. SEED, a number, gives other
inputs than another seed. DIR holds a library with the core and the application protocols, as
`CPB_CONFORMANCE_SUITE=application-protocols sh tools/build_core_library.sh COMMIT DIR` makes it.

A fuzzer runs in rounds. Each round has a seed of its own, made of SEED, the name of the fuzzer and the number
of the round, and enough inputs for every cipher suite to be met in every part of every fuzzer
(tests/README.md). Seeds that follow one another would not do: the schedules of a round have the seeds that
differ from its own only in their last bits, so the rounds of such seeds play the same schedules. The next
round goes to the
fuzzer that has run the shortest time so far, so a slow fuzzer gets as much time as a quick one. No round
starts that would end after SECONDS, going by the longest one of that fuzzer, but each fuzzer runs at least
once. A fuzzer ends at its first failure; the others go on.

With --summary the table is added to FILE as well, such as the summary of a job of GitHub Actions. The exit
status is 0 if no fuzzer failed, and 1 if one did or if the fuzzers did not build.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from threading import Lock

import run_tests

FUZZER = "fuzz_"
# The test of the application protocols that plays random runs from the same variables; its file keeps the
# name of what it tests.
RANDOM_RUNS = "both_sides_agree_in_every_run"
SEED_VARIABLE = "CPB_FUZZ_SEED"
INPUTS_VARIABLE = "CPB_FUZZ_INPUTS"
# The most that the table in tests/README.md asks for.
INPUTS_FOR_EVERY_SUITE = 1600
# A seed is a number of 64 bits.
BYTES_OF_A_SEED = 8


@dataclass
class Fuzzer:
    """A fuzzer, and what its rounds have given so far."""

    suite: str
    program: run_tests.Program
    test: str
    rounds: int = 0
    seconds: float = 0
    longest: float = 0
    running: bool = False
    failed_with: int | None = None

    def may_start(self, seconds_left: float) -> bool:
        if self.running or self.failed_with is not None:
            return False
        return not self.rounds or self.longest <= seconds_left


@dataclass
class Rounds:
    """The rounds of all fuzzers, which several threads run."""

    fuzzers: Sequence[Fuzzer]
    seed: int
    seconds: float
    clock: Callable[[], float] = time.monotonic
    lock: Lock = field(default_factory=Lock)

    def run(self, jobs: int) -> None:
        end = self.clock() + self.seconds
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            for thread in [pool.submit(self.run_until, end) for _ in range(jobs)]:
                thread.result()

    def run_until(self, end: float) -> None:
        """Runs one round after the other. It ends when no fuzzer may start: one that runs now goes on in the
        thread that runs it."""
        while fuzzer := self.next_fuzzer(end):
            self.run_round(fuzzer)

    def next_fuzzer(self, end: float) -> Fuzzer | None:
        with self.lock:
            ready = [fuzzer for fuzzer in self.fuzzers if fuzzer.may_start(end - self.clock())]
            chosen = min(ready, key=lambda fuzzer: fuzzer.seconds, default=None)
            if chosen:
                chosen.running = True
            return chosen

    def run_round(self, fuzzer: Fuzzer) -> None:
        seed, start = seed_of_round(self.seed, fuzzer.test, fuzzer.rounds), self.clock()
        status, output = run_tests.run(fuzzer.program, fuzzer.test, variables(seed))
        taken = self.clock() - start
        with self.lock:
            fuzzer.running = False
            fuzzer.rounds += 1
            fuzzer.seconds += taken
            fuzzer.longest = max(fuzzer.longest, taken)
            if status:
                fuzzer.failed_with = seed
                print(output)
            word = "failed" if status else "no failure"
            print(f"{fuzzer.test}: seed {seed}, {taken:.0f} s, {word}", flush=True)


def seed_of_round(seed: int, test: str, number: int) -> int:
    """The seed of one round of a fuzzer in a run with the seed `seed`."""
    digest = hashlib.sha256(f"{seed} {test} {number}".encode()).digest()
    return int.from_bytes(digest[:BYTES_OF_A_SEED])


def variables(seed: int) -> dict[str, str]:
    """The variables that make a round."""
    return {SEED_VARIABLE: str(seed), INPUTS_VARIABLE: str(INPUTS_FOR_EVERY_SUITE)}


def is_fuzzer(test: str) -> bool:
    return test.startswith(FUZZER) or test == RANDOM_RUNS


def fuzzers_of(suite: str) -> list[Fuzzer] | None:
    """The fuzzers of a suite, built; none if they do not build."""
    programs = run_tests.build(suite)
    if programs is None:
        return None
    tests = [(program, test) for program in programs for test in run_tests.tests_of(program)]
    return [Fuzzer(suite, program, test) for program, test in tests if is_fuzzer(test)]


def summary(fuzzers: Sequence[Fuzzer]) -> str:
    """The table of the run in Markdown, and how to repeat each failure."""
    lines = [
        "Fuzzers of the conformance workspace in `tests/`:",
        "",
        f"| Fuzzer | Rounds of {INPUTS_FOR_EVERY_SUITE} inputs a part | Seconds | Result |",
        "| --- | ---: | ---: | --- |",
    ]
    for fuzzer in fuzzers:
        word = "no failure" if fuzzer.failed_with is None else "**failed**"
        lines.append(f"| `{fuzzer.test}` | {fuzzer.rounds} | {fuzzer.seconds:.0f} | {word} |")
    for fuzzer in fuzzers:
        if fuzzer.failed_with is None:
            continue
        settings = " ".join(f"{name}={text}" for name, text in variables(fuzzer.failed_with).items())
        repeat = f"{settings} python3 tools/run_tests.py --suite {fuzzer.suite} --filter {fuzzer.test}"
        lines += ["", f"`{fuzzer.test}` failed. To repeat it with the same library:", "", f"    {repeat}"]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="run_suite_fuzzers.py")
    parser.add_argument("seconds", type=int)
    parser.add_argument("seed", type=int)
    parser.add_argument("--jobs", type=int, default=len(os.sched_getaffinity(0)))
    parser.add_argument("--summary", type=Path)
    arguments = parser.parse_args(argv)
    if arguments.jobs < 1:
        parser.error("--jobs takes a number of at least 1")
    fuzzers: list[Fuzzer] = []
    for suite in run_tests.SUITES:
        found = fuzzers_of(suite)
        if not found:
            print(f"the suite {suite} gave no fuzzer to run")
            return 1
        fuzzers += found
    Rounds(fuzzers, arguments.seed, arguments.seconds).run(arguments.jobs)
    text = summary(fuzzers)
    print(text)
    if arguments.summary:
        with arguments.summary.open("a") as file:
            file.write(text)
    return int(any(fuzzer.failed_with is not None for fuzzer in fuzzers))


if __name__ == "__main__":
    sys.exit(main())

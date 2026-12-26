#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Changes the library on purpose, one small change at a time, and asks whether the conformance suite notices.

    CPB_PYTHON=PYTHON python3 tools/run_suite_mutants.py FOLDER [--seconds NUMBER] [--lines FILE] [--jobs NUMBER]
        [--side-by-side NUMBER] [--files PATTERN ...] [--memory-gib NUMBER] [--report-seconds NUMBER]

A change that no test notices is called missed: the suite does not check that part of the behaviour, or
the change makes no difference that a user of the library could see. cargo-mutants (https://mutants.rs) lists
the changes, called mutants, but can only run the tests of Cargo's packages; so this script puts each into a copy
of the last commit of this repository, builds the library, and runs the tests of the suite, but the long ones, until
one fails. The tests that caught other mutants of the same file run first, then the quickest.

FOLDER keeps the results from run to run: trials.jsonl has the last trial of each mutant. A run goes on where the
last one ended: with the mutants never tried, then with those tried with an earlier version of the tests. A mutant of a
file that has changed since is forgotten. At the end FOLDER/missed.txt and FOLDER/not-reached.txt list these mutants
by name, and FOLDER/failed-before.txt the tests that fail on the library as it is and are therefore of no use here.
What is printed has numbers only.

--seconds ends the run after that time. --lines names a report in the lcov format of the lines the tests reach at this
commit (.github/scripts/measure_suite_coverage.sh writes lines.info): a mutant in lines that no test reaches is
counted as not reached and not tried. --jobs is the number of processors to use, --side-by-side the number of mutants
tried at a time. A test that uses SLOWER times the time it takes on the library as it is counts as failed: a mutant may
never end.

The exit status is 0 if the run ended by itself, 2 if it did not start, 130 if it was stopped by hand.
"""

from __future__ import annotations

import argparse
import hashlib
import math
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from pathlib import Path

import mutants
import random_findings
import run_tests
from mutants import Mutant, Trials
from process_groups import BYTES_OF_A_GIB, Processes, StoppedError, say
from reached_lines import ReachedLines

ROOT = Path(__file__).resolve().parents[1]
FILES = (
    "crates/cpb/src/**",
    "crates/cpb-ffi/src/**",
    "crates/cpb-application-protocols/src/**",
    "crates/cpb-application-protocols-ffi/src/**",
)
PACKAGE = "cpb-application-protocols-ffi"
DECLARATIONS = "cpb-application-protocols-sys"
NATIVE_LIBRARIES = "native-static-libs: "
LIBRARY = "libcpb.so"
ENDED, NOT_STARTED = 0, 2
REPORT_SECONDS = 180
LOOK_SECONDS = 2
MEMORY_GIB = 32
JOBS_OF_A_MUTANT = 8
SECONDS_OF_A_MINUTE = 60
SLOWER = 10
LEAST_SECONDS = 20
# The build of a mutant is quick rather than its library: the tests are few and end at the first failure.
QUICK_BUILD = {
    "CARGO_PROFILE_RELEASE_LTO": "off",
    "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "16",
    "CARGO_INCREMENTAL": "1",
}


class NotStartedError(RuntimeError):
    """The run cannot begin; the text says why."""


class NoMemoryError(RuntimeError):
    """A build was ended because the run held too much memory; nothing is known of its mutant."""


@dataclass(frozen=True)
class Test:
    """A test of the suite, and how long it takes on the library as it is."""

    program: run_tests.Program
    name: str
    seconds: float = 0


@dataclass
class Copy:
    """A copy of the repository in which one mutant at a time is built."""

    folder: Path
    jobs: int
    processes: Processes
    unchanged: str = ""
    native: str = ""

    @property
    def source(self) -> Path:
        return self.folder / "source"

    @property
    def library(self) -> Path:
        return self.folder / "library"

    def clone(self) -> None:
        """Takes the last commit of the repository."""
        self.folder.mkdir(parents=True)
        clone = ["git", "clone", "--quiet", "--shared", str(ROOT), str(self.source)]
        subprocess.run(clone, check=True, capture_output=True)

    def build_unchanged(self) -> None:
        if not self.build():
            message = f"the library as it is does not build: cargo rustc --release --package {PACKAGE}"
            raise NotStartedError(message)
        self.unchanged = self.hash()

    def build(self) -> bool:
        """Builds the library of the copy as it stands."""
        output = self.folder / "build.txt"
        command = ["cargo", "rustc", "--color=never", "--release", "--locked", f"--package={PACKAGE}", "--lib"]
        command += ["--all-features", f"--target-dir={self.folder / 'target'}", f"--jobs={self.jobs}"]
        command += ["--", "--print=native-static-libs"]
        status, too_large = self.processes.run(command, self.source, QUICK_BUILD, output)
        if too_large:
            raise NoMemoryError
        if status:
            return False
        # The system libraries that the library needs, which rustc says.
        said = [line for line in output.read_text(errors="replace").splitlines() if NATIVE_LIBRARIES in line]
        if said:
            self.native = said[-1].partition(NATIVE_LIBRARIES)[2]
        static = self.folder / "target" / "release" / f"lib{PACKAGE.replace('-', '_')}.a"
        command = ["sh", "tools/wrap_library.sh", str(static), str(self.library), DECLARATIONS]
        status, _ = self.processes.run(command, self.source, {"NATIVE_LIBRARIES": self.native}, output)
        return status == 0

    def hash(self) -> str:
        return hashlib.sha256((self.library / LIBRARY).read_bytes()).hexdigest()

    def try_mutant(self, mutant: Mutant, tests: Sequence[Test]) -> tuple[str, str]:
        """Builds a mutant and runs the tests; gives the outcome, and the test that caught it if one did."""
        path = self.source / mutant.file
        before = path.read_text()
        path.write_text(mutants.patched(before, mutant.patch))
        try:
            if not self.build():
                return mutants.NOT_BUILT, ""
        finally:
            path.write_text(before)
        if self.hash() == self.unchanged:
            return mutants.SAME_LIBRARY, ""
        caught = self.first_failure(tests)
        return (mutants.CAUGHT, caught.name) if caught else (mutants.MISSED, "")

    def first_failure(self, tests: Sequence[Test]) -> Test | None:
        """Runs the tests, as many at once as this copy has processors, until one of them fails."""
        waiting = iter(tests)
        with ThreadPoolExecutor(self.jobs) as pool:
            running: dict[Future[tuple[int, float]], Test] = {}
            while True:
                for test in waiting:
                    running[pool.submit(self.run_test, test)] = test
                    if len(running) == self.jobs:
                        break
                if not running:
                    return None
                ended, _ = wait(running, return_when=FIRST_COMPLETED)
                failed = [running[each] for each in ended if each.result()[0]]
                if failed:
                    # Those beside it are waited for, no longer than each may take.
                    return failed[0]
                running = {each: test for each, test in running.items() if each not in ended}

    def run_test(self, test: Test) -> tuple[int, float]:
        """Runs one test with the library of this copy; gives its exit status and the time it took."""
        output = self.folder / f"test-{threading.get_ident()}.txt"
        command = [test.program.path, "--exact", test.name, "--include-ignored", "--test-threads=1"]
        # It is looked for here before the folder that is written in the test program.
        variables = {"LD_LIBRARY_PATH": str(self.library)}
        limit = max(LEAST_SECONDS, math.ceil(test.seconds * SLOWER)) if test.seconds else None
        begun = time.monotonic()
        status, _ = self.processes.run(command, test.program.folder, variables, output, limit)
        output.unlink()
        return status, time.monotonic() - begun


@dataclass
class Run:
    """A run over the mutants that are to be tried."""

    trials: Trials
    tests: Sequence[Test]
    suite: str
    waiting: list[Mutant]
    processes: Processes
    lock: threading.Lock = field(default_factory=threading.Lock)
    stopped: threading.Event = field(default_factory=threading.Event)
    outcomes: Counter[str] = field(default_factory=Counter)
    broken: list[BaseException] = field(default_factory=list)
    begun: float = field(default_factory=time.monotonic)

    def leave_out_what_no_test_reaches(self, reached: ReachedLines) -> None:
        for mutant in [each for each in self.waiting if not mutants.is_reached(each, reached)]:
            self.waiting.remove(mutant)
            self.note(mutant, mutants.NOT_REACHED, "")

    def note(self, mutant: Mutant, outcome: str, test: str) -> None:
        with self.lock:
            self.trials.add(mutant, outcome, test, self.suite)
            self.outcomes[outcome] += 1

    def go(self, copies: Sequence[Copy], seconds: float | None, report_seconds: float, memory: int) -> bool:
        """Tries the mutants until there are none left, the time is over or the run is stopped; tells whether it
        was stopped by hand."""
        threads = [threading.Thread(target=self.try_mutants, args=[copy]) for copy in copies]
        for thread in threads:
            thread.start()
        reported = time.monotonic()
        while any(thread.is_alive() for thread in threads) and not self.stopped.wait(LOOK_SECONDS):
            if seconds is not None and time.monotonic() - self.begun >= seconds:
                break
            self.processes.keep_below(memory)
            if time.monotonic() - reported >= report_seconds:
                reported = time.monotonic()
                self.report()
        is_by_hand = self.stopped.is_set()
        self.stopped.set()
        self.processes.stop()
        for thread in threads:
            thread.join()
        return is_by_hand and not self.broken

    def try_mutants(self, copy: Copy) -> None:
        try:
            while not self.stopped.is_set():
                with self.lock:
                    if not self.waiting:
                        return
                    mutant = self.waiting.pop(0)
                    ordered = self.ordered(mutant)
                try:
                    self.note(mutant, *copy.try_mutant(mutant, ordered))
                except NoMemoryError:
                    say("a mutant was not tried for want of memory; a later run tries it")
        except StoppedError:
            return
        except BaseException as error:
            self.broken.append(error)
            self.stopped.set()
            raise

    def ordered(self, mutant: Mutant) -> list[Test]:
        """The tests for a mutant: those that caught others of its file, then the quickest."""
        killers = {name: place for place, name in enumerate(self.trials.killers(mutant.file))}
        return sorted(self.tests, key=lambda test: (killers.get(test.name, len(killers)), test.seconds))

    def report(self) -> None:
        minutes = (time.monotonic() - self.begun) / SECONDS_OF_A_MINUTE
        say(f"alive {minutes:.0f} min: {self.said()}")

    def said(self) -> str:
        with self.lock:
            counts = ", ".join(f"{self.outcomes[outcome]} {outcome}" for outcome in mutants.OUTCOMES)
            return f"{self.outcomes.total()} mutants done: {counts}; {len(self.waiting)} wait"


def list_mutants(files: Sequence[str], source: Path) -> list[Mutant]:
    command = ["cargo", "mutants", "--list", "--json", "--diff", "--workspace", *(f"--file={each}" for each in files)]
    ran = subprocess.run(command, cwd=source, capture_output=True, text=True, check=False)
    if ran.returncode:
        message = f"cargo mutants gave no list, exit status {ran.returncode}"
        raise NotStartedError(message)
    return mutants.listed(ran.stdout, source)


def git(*arguments: str) -> str:
    ran = subprocess.run(["git", "-C", str(ROOT), *arguments], capture_output=True, text=True, check=True)
    return ran.stdout.strip()


def tests_that_pass(copy: Copy, jobs: int, folder: Path) -> list[Test]:
    """The tests of both suites, but the long ones, that pass on the library as it is, with their times."""
    os.environ["CPB_LIBRARY_DIR"] = str(copy.library)
    tests = []
    for suite in run_tests.SUITES:
        programs = run_tests.build(suite)
        if programs is None:
            message = f"the tests of the suite {suite} do not build"
            raise NotStartedError(message)
        names = [(program, name) for program in programs for name in run_tests.tests_of(program)]
        tests += [Test(program, name) for program, name in names if run_tests.is_chosen(name, long_too=False, text="")]
    with ThreadPoolExecutor(jobs) as pool:
        ended = list(pool.map(copy.run_test, tests))
    failed = [test.name for test, (status, _) in zip(tests, ended, strict=True) if status]
    (folder / "failed-before.txt").write_text("".join(f"{name}\n" for name in failed))
    passed = [
        Test(test.program, test.name, seconds)
        for test, (status, seconds) in zip(tests, ended, strict=True)
        if not status
    ]
    say(f"the library as it is: {len(passed)} tests pass, {len(failed)} fail and are left out (failed-before.txt)")
    if not passed:
        message = "no test passes on the library as it is"
        raise NotStartedError(message)
    return passed


def read_arguments(argv: list[str] | None) -> argparse.Namespace:
    processors = len(os.sched_getaffinity(0))
    parser = argparse.ArgumentParser(prog="run_suite_mutants.py")
    parser.add_argument("folder", type=Path)
    parser.add_argument("--seconds", type=float)
    parser.add_argument("--lines", type=Path)
    parser.add_argument("--jobs", type=int, default=processors)
    parser.add_argument("--side-by-side", type=int)
    parser.add_argument("--files", nargs="+", default=FILES)
    parser.add_argument("--memory-gib", type=float, default=MEMORY_GIB)
    parser.add_argument("--report-seconds", type=float, default=REPORT_SECONDS)
    arguments = parser.parse_args(argv)
    if arguments.side_by_side is None:
        arguments.side_by_side = max(1, arguments.jobs // JOBS_OF_A_MUTANT)
    if not 1 <= arguments.side_by_side <= arguments.jobs:
        parser.error("--jobs and --side-by-side take numbers of at least 1, and there are no fewer jobs than mutants")
    return arguments


def start(arguments: argparse.Namespace, folder: Path, processes: Processes) -> tuple[Run, list[Copy]]:
    """Lists the mutants, and makes the copies and the tests ready."""
    jobs = arguments.jobs // arguments.side_by_side
    copies = [Copy(folder / "copies" / str(number), jobs, processes) for number in range(arguments.side_by_side)]
    for copy in copies:
        copy.clone()
    listed = list_mutants(arguments.files, copies[0].source)
    suite = git("rev-parse", "HEAD:tests")
    trials = Trials(folder / "trials.jsonl")
    trials.keep_only(listed)
    waiting = trials.in_order(listed, suite)
    say(f"{len(listed)} mutants, {len(waiting)} of them to try with these tests")
    run = Run(trials, [], suite, waiting, processes)
    if arguments.lines:
        run.leave_out_what_no_test_reaches(ReachedLines.read(arguments.lines.read_text()))
    if waiting:
        with ThreadPoolExecutor(len(copies)) as pool:
            list(pool.map(Copy.build_unchanged, copies))
        run.tests = tests_that_pass(copies[0], arguments.jobs, folder)
    return run, copies


def write_lists(trials: Trials, folder: Path) -> None:
    for outcome, file in ((mutants.MISSED, "missed.txt"), (mutants.NOT_REACHED, "not-reached.txt")):
        (folder / file).write_text("".join(f"{trial.name}\n" for trial in trials.with_outcome(outcome)))


def main(argv: list[str] | None = None) -> int:
    arguments = read_arguments(argv)
    folder = arguments.folder.resolve()
    folder.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(folder / "copies", ignore_errors=True)
    processes = Processes()
    by_hand = threading.Event()

    def stop(*_: object) -> None:
        by_hand.set()
        # Another thread stops the processes: this one may hold their lock.
        threading.Thread(target=processes.stop).start()

    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, stop)
    try:
        run, copies = start(arguments, folder, processes)
        run.stopped = by_hand
        is_by_hand = run.go(
            copies, arguments.seconds, arguments.report_seconds, int(arguments.memory_gib * BYTES_OF_A_GIB)
        )
    except StoppedError:
        print("stopped before the first mutant")
        return run_tests.STOPPED
    except NotStartedError as error:
        print(error)
        return run_tests.STOPPED if by_hand.is_set() else NOT_STARTED
    finally:
        shutil.rmtree(folder / "copies", ignore_errors=True)
    write_lists(run.trials, folder)
    known = Counter(trial.outcome for trial in run.trials.of_mutants.values())
    tried = {outcome: run.outcomes[outcome] for outcome in mutants.OUTCOMES}
    of_all_runs = {outcome: known[outcome] for outcome in mutants.OUTCOMES}
    random_findings.write_result(folder, {"tried": tried, "of all runs": of_all_runs, "wait": len(run.waiting)})
    print(f"mutants: {run.said()}")
    print(f"of all runs so far: {', '.join(f'{number} {outcome}' for outcome, number in of_all_runs.items())}")
    print(f"the names are in {folder / 'missed.txt'} and {folder / 'not-reached.txt'}", flush=True)
    if run.broken:
        print(f"the run ended by itself: {type(run.broken[0]).__name__}")
        return NOT_STARTED
    return run_tests.STOPPED if is_by_hand else ENDED


if __name__ == "__main__":
    sys.exit(main())

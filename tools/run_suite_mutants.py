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
one fails. The tests that caught other mutants of the same file run first, then the quickest; a long test starts as soon
as the others would end before it, so that it does not run alone at the end.

Before the first mutant the tests run on the library as it is, which tells those that pass and how long each takes.
FOLDER/times.jsonl keeps the times as long as the library and the tests stay the same, so a later run, or one that
goes on after a stop, runs only the tests that are not there, those first that took the longest with an earlier library.

FOLDER keeps the results from run to run: trials.jsonl has the last trial of each mutant. A run goes on where the
last one ended: with the mutants never tried, then with those tried with an earlier version of the tests. A mutant of a
file that has changed since is forgotten. At the end FOLDER/missed.txt and FOLDER/not-reached.txt list these mutants
by name, and FOLDER/failed-before.txt the tests that fail on the library as it is and are therefore of no use here.
What is printed has numbers only.

--seconds ends the run after that time, be it before the first mutant. --lines names a report in the lcov format of
the lines the tests reach at this commit (.github/scripts/measure_suite_coverage.sh writes lines.info): a mutant in
lines that no test reaches is counted as not reached and not tried. --jobs is the number of processors to use,
--side-by-side the number of mutants tried at a time. A test that uses SLOWER times the time it takes on the library as
it is counts as failed: a mutant may never end.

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
from collections import Counter, deque
from collections.abc import Callable, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from pathlib import Path

import mutants
import random_findings
import run_tests
from mutants import KnownTimes, Mutant, Trials
from process_groups import BYTES_OF_A_GIB, Processes, StoppedError, say
from reached_lines import ReachedLines

ROOT = Path(__file__).resolve().parents[1]
# What the library and the tests are made of.
PARTS_OF_THE_BUILD = ("Cargo.lock", "Cargo.toml", "crates", "include", "rust-toolchain.toml", "tests", "tools")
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

    @property
    def key(self) -> str:
        return f"{self.program.name} {self.name}"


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
        try:
            is_built = self.build()
        except NoMemoryError:
            message = "the library as it is was not built for want of memory: see --memory-gib"
            raise NotStartedError(message) from None
        if not is_built:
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
class Watch:
    """Looks after a run while its threads work: the end of its time, its memory, and a line now and then."""

    processes: Processes
    stopped: threading.Event
    seconds: float | None = None
    report_seconds: float = REPORT_SECONDS
    memory: int = MEMORY_GIB * BYTES_OF_A_GIB
    begun: float = field(default_factory=time.monotonic)

    def is_time_over(self) -> bool:
        return self.seconds is not None and time.monotonic() - self.begun >= self.seconds

    def until(self, is_done: Callable[[], bool], said: Callable[[], str]) -> None:
        """Waits until the work is done, the time is over or the run is stopped; in the last two cases it ends the
        processes of the run, which ends the work."""
        reported = time.monotonic()
        while not is_done():
            if self.stopped.wait(LOOK_SECONDS) or self.is_time_over():
                self.processes.stop()
                return
            self.processes.keep_below(self.memory)
            if time.monotonic() - reported >= self.report_seconds:
                reported = time.monotonic()
                say(f"alive {(reported - self.begun) / SECONDS_OF_A_MINUTE:.0f} min: {said()}")


@dataclass
class Run:
    """A run over the mutants that are to be tried."""

    trials: Trials
    tests: Sequence[Test]
    suite: str
    waiting: list[Mutant]
    lock: threading.Lock = field(default_factory=threading.Lock)
    stopped: threading.Event = field(default_factory=threading.Event)
    outcomes: Counter[str] = field(default_factory=Counter)
    broken: list[BaseException] = field(default_factory=list)

    def leave_out_what_no_test_reaches(self, reached: ReachedLines) -> None:
        for mutant in [each for each in self.waiting if not mutants.is_reached(each, reached)]:
            self.waiting.remove(mutant)
            self.note(mutant, mutants.NOT_REACHED, "")

    def note(self, mutant: Mutant, outcome: str, test: str) -> None:
        with self.lock:
            self.trials.add(mutant, outcome, test, self.suite)
            self.outcomes[outcome] += 1

    def go(self, copies: Sequence[Copy], watch: Watch) -> None:
        """Tries the mutants until there are none left, the time is over or the run is stopped."""
        threads = [threading.Thread(target=self.try_mutants, args=[copy]) for copy in copies]
        for thread in threads:
            thread.start()
        watch.until(lambda: not any(thread.is_alive() for thread in threads), self.said)
        for thread in threads:
            thread.join()

    def try_mutants(self, copy: Copy) -> None:
        try:
            while not self.stopped.is_set():
                with self.lock:
                    if not self.waiting:
                        return
                    mutant = self.waiting.pop(0)
                    ordered = self.ordered(mutant, copy.jobs)
                try:
                    self.note(mutant, *copy.try_mutant(mutant, ordered))
                except StoppedError:
                    with self.lock:
                        self.waiting.insert(0, mutant)
                    return
                except NoMemoryError:
                    say("a mutant was not tried for want of memory; a later run tries it")
        except BaseException as error:
            self.broken.append(error)
            self.stopped.set()
            raise

    def ordered(self, mutant: Mutant, jobs: int) -> list[Test]:
        """The tests for a mutant: those that caught others of its file, then the quickest, but a long one as soon as
        the others, shared by the jobs, would end before it."""
        killers = {name: place for place, name in enumerate(self.trials.killers(mutant.file))}
        first = sorted((test for test in self.tests if test.name in killers), key=lambda test: killers[test.name])
        others = deque(sorted((test for test in self.tests if test.name not in killers), key=lambda test: test.seconds))
        left = sum(test.seconds for test in others)
        while others:
            is_long = others[-1].seconds * jobs >= left
            first.append(others.pop() if is_long else others.popleft())
            left -= first[-1].seconds
        return first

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


def list_tests(copy: Copy) -> list[Test]:
    """The tests of both suites, but the long ones."""
    output = copy.folder / "tests.txt"
    tests = []
    for suite in run_tests.SUITES:
        command, variables = run_tests.build_command(suite), {"CPB_LIBRARY_DIR": str(copy.library)}
        status, too_large = copy.processes.run(command, run_tests.TESTS, variables, output)
        said = output.read_text(errors="replace")
        if status:
            print("\n".join(line for line in said.splitlines() if not line.startswith("{")))
            reason = " for want of memory: see --memory-gib" if too_large else ""
            message = f"the tests of the suite {suite} do not build{reason}"
            raise NotStartedError(message)
        programs = run_tests.test_programs(said)
        names = [(program, name) for program in programs for name in run_tests.tests_of(program)]
        tests += [Test(program, name) for program, name in names if run_tests.is_chosen(name, long_too=False, text="")]
    return tests


@dataclass
class FirstPass:
    """The work before the first mutant: the library as it is, and the tests that pass on it, with their times."""

    copies: Sequence[Copy]
    known: KnownTimes
    folder: Path
    is_building: bool = True
    all: int = 0
    kept: int = 0
    failed: list[str] = field(default_factory=list)

    def go(self, jobs: int) -> list[Test]:
        with ThreadPoolExecutor(len(self.copies)) as pool:
            list(pool.map(Copy.build_unchanged, self.copies))
        return self.tests_that_pass(list_tests(self.copies[0]), jobs)

    def tests_that_pass(self, tests: Sequence[Test], jobs: int) -> list[Test]:
        new = [test for test in tests if test.key not in self.known.seconds]
        # Of a test that is not known, nothing says that it is quick.
        new.sort(key=lambda test: self.known.earlier.get(test.key, math.inf), reverse=True)
        self.all, self.kept, self.is_building = len(tests), len(tests) - len(new), False
        say(self.said())
        with ThreadPoolExecutor(jobs) as pool:
            list(pool.map(self.measure, new))
        (self.folder / "failed-before.txt").write_text("".join(f"{name}\n" for name in sorted(self.failed)))
        known = self.known.seconds
        passed = [Test(test.program, test.name, known[test.key]) for test in tests if test.key in known]
        say(f"{self.said()}, {len(passed)} pass; those that fail are left out (failed-before.txt)")
        if not passed:
            message = "no test passes on the library as it is"
            raise NotStartedError(message)
        seconds = [test.seconds for test in passed]
        say(f"  one after another these tests take {sum(seconds):.0f} s, the longest of them {max(seconds):.0f} s")
        return passed

    def measure(self, test: Test) -> None:
        status, seconds = self.copies[0].run_test(test)
        # A test that fails is not kept: the next run tries it again.
        if status:
            self.failed.append(test.name)
        else:
            self.known.add(test.key, seconds)

    def said(self) -> str:
        if self.is_building:
            return "building the library as it is and the tests"
        done = len(self.known.seconds) + len(self.failed)
        counts = f"{done} of {self.all} tests done, {self.kept} of them in earlier runs, {len(self.failed)} fail"
        return f"the library as it is: {counts}"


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
    """Makes the copies, and lists the mutants that are to be tried."""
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
    run = Run(trials, [], suite, waiting)
    if arguments.lines:
        run.leave_out_what_no_test_reaches(ReachedLines.read(arguments.lines.read_text()))
    return run, copies


def do_first_pass(first: FirstPass, jobs: int, watch: Watch) -> list[Test] | None:
    """Gives the tests that pass, or none if the time was over or the run was stopped before all were known."""
    with ThreadPoolExecutor(1) as pool:
        work = pool.submit(first.go, jobs)
        watch.until(work.done, first.said)
        try:
            return work.result()
        except StoppedError:
            say(f"ended before the first mutant; {first.said()}; a later run goes on from there")
            return None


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
    memory = int(arguments.memory_gib * BYTES_OF_A_GIB)
    watch = Watch(processes, by_hand, arguments.seconds, arguments.report_seconds, memory)

    def stop(*_: object) -> None:
        by_hand.set()
        # Another thread stops the processes: this one may hold their lock.
        threading.Thread(target=processes.stop).start()

    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, stop)
    try:
        run, copies = start(arguments, folder, processes)
        run.stopped = by_hand
        if run.waiting:
            parts = git("rev-parse", *(f"HEAD:{part}" for part in PARTS_OF_THE_BUILD))
            first = FirstPass(copies, KnownTimes(folder / "times.jsonl", mutants.digest(parts)), folder)
            tests = do_first_pass(first, arguments.jobs, watch)
            if tests:
                run.tests = tests
                run.go(copies, watch)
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
    return run_tests.STOPPED if by_hand.is_set() else ENDED


if __name__ == "__main__":
    sys.exit(main())

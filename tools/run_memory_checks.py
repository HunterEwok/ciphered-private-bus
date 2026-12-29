#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Runs every test of the conformance workspace, the long ones too, under a checker of memory.

    CPB_LIBRARY_DIR=DIR python3 tools/run_memory_checks.py CHECKER FOLDER [--jobs NUMBER] [--filter TEXT]
        [--report-seconds NUMBER] [--memory-gib NUMBER] [--suppressions FILE]

CHECKER is one of:

  sanitizers  AddressSanitizer and LeakSanitizer: accesses outside an object or after its end, and memory that
              is never given back. The library is to be built with CPB_LIBRARY_BUILD=sanitized (see
              tools/build_core_library.sh), which also checks its C code for undefined behaviour and its Rust
              code for overflow and broken preconditions. The tests are built with the sanitizer too, by the
              nightly toolchain that CPB_SANITIZER_TOOLCHAIN names.
  valgrind    Valgrind's memcheck on the library as it is released: besides the above, decisions that depend
              on memory nobody has written. It is much slower. CARGO_PROFILE_RELEASE_DEBUG=line-tables-only
              at the build of the library gives the reports their lines and leaves the code as it is. The
              optimizer may test bytes that nobody has written where the outcome does not depend on them:
              --suppressions gives Valgrind a file of such reports to leave out. On a library built with
              CPB_LIBRARY_BUILD=unoptimized there are none in this repository's own packages, so what the file hides
              is checked there.

DIR holds a library with the core and the application protocols. FOLDER is new or empty and receives the
findings: a report of the checker, or a test that fails. A report says whose code it names, since the simulator and
the devices played by the tests have errors and leaks of their own: that of the library, that of
something the library called, such as a function of the application, or code outside the library. Reports that
differ only in their numbers are one kind, whatever the test. FOLDER/findings/kind-N keeps the first cases of a
kind, with the whole report and the command that repeats it, and FOLDER/findings/kinds.txt lists the kinds.
Under Valgrind the first test with a report of a new kind runs once more at once, with --track-origins=yes, which
is slower still: again.txt beside the report says where a value that nobody had written was created.

The tests that go through every order of a few events of a group (tests/conformance/tests/orders_of_events.rs) take
one event alone out of its order, unless CPB_EVENTS_IN_ANY_ORDER says more: longer rows try other orders of the same
work of the library, which the tests without a checker do.

The longest tests start first, as tests/long-tests.toml has their times. Ctrl-C or SIGTERM ends the run and every
process of it, and it prints what it found so far. The exit status is 0 if nothing was found, 1 if something was, 2 if
the run did not start, and 130 if it was stopped before every test had run.
"""

from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import memory_reports
import random_findings
import run_tests
from memory_reports import Report
from process_groups import BYTES_OF_A_GIB, Processes, StoppedError, say
from random_findings import Case, Findings

NOTHING_FOUND, FOUND, NOT_STARTED = 0, 1, 2
REPORT_SECONDS = 180
MEMORY_GIB = 32
MEMORY_SECONDS = 2
SECONDS_OF_A_MINUTE = 60
# The status with which a checker ends a test that it has a report of; no test program ends with it.
REPORTED = 99
LIBRARY_VARIABLE = "CPB_LIBRARY_DIR"
TOOLCHAIN_VARIABLE = "CPB_SANITIZER_TOOLCHAIN"
RESULTS_VARIABLE = "CPB_RESULTS_LOG"
# How many events of a group come in any order, and how many a checker lets.
EVENTS_VARIABLE = "CPB_EVENTS_IN_ANY_ORDER"
FEWEST_EVENTS = "1"
# A call takes many times longer under a checker; that is no finding of a fuzzer.
SECONDS_FOR_ONE_INPUT = {"CPB_FUZZ_INPUT_SECONDS": "3600"}
# The code built with checks or without optimization has larger frames than the released code.
STACK_MIB = 256
STACK_BYTES = STACK_MIB * 1024**2
CALLS_OF_A_STACK = 40
REPORT_FILE, RESULTS_FILE, OUTPUT_FILE = "report", "results.jsonl", "output.txt"
# What a library built with the sanitizer asks of the program that loads it.
SANITIZER_SYMBOL = "__asan_init"
PASSED, FAILED, WITH_A_REPORT = "passed", "failed", "with a report"


@dataclass(frozen=True)
class Checker:
    """A checker of memory: the variables of the build of the tests and of each test, the words before the
    command of a test, and how its reports are read."""

    name: str
    is_library_sanitized: bool
    variables: Mapping[str, str]
    before: Callable[[Path], list[str]]
    read: Callable[[str], list[Report]]
    # The options of this script that the command which repeats a finding has to have.
    options: str = ""
    # What follows those words when the first test with a report of a new kind runs once more, if it does.
    when_repeated: Sequence[str] = ()


def host(toolchain: str) -> str:
    """The target of this machine."""
    command = ["rustc", f"+{toolchain}", "--print", "host-tuple"]
    return subprocess.run(command, capture_output=True, text=True, check=True).stdout.strip()


def sanitizers() -> Checker:
    toolchain = os.environ.get(TOOLCHAIN_VARIABLE, "nightly")
    options = {
        "exitcode": REPORTED,
        "detect_leaks": 1,
        # A check of undefined behaviour ends the program with an illegal instruction, a panic with an abort.
        "handle_sigill": 1,
        "handle_abort": 1,
        "strict_string_checks": 1,
        "malloc_context_size": CALLS_OF_A_STACK,
        "stack_trace_format": f'"{memory_reports.FRAME_FORMAT}"',
    }
    variables = {
        "RUSTUP_TOOLCHAIN": toolchain,
        "RUSTFLAGS": "-Zsanitizer=address -Cforce-frame-pointers=yes",
        # With a target named, the build scripts are built without the sanitizer.
        "CARGO_BUILD_TARGET": host(toolchain),
        "RUST_MIN_STACK": str(STACK_BYTES),
    }

    def in_folder(folder: Path) -> list[str]:
        given = {**options, "log_path": folder / REPORT_FILE}
        return ["env", f"ASAN_OPTIONS={':'.join(f'{name}={value}' for name, value in given.items())}"]

    return Checker("sanitizers", True, variables, in_folder, memory_reports.of_sanitizers)


def valgrind(suppressions: Path | None = None) -> Checker:
    left_out = [f"--suppressions={suppressions}"] if suppressions else []

    def in_folder(folder: Path) -> list[str]:
        return [
            "valgrind",
            *left_out,
            f"--error-exitcode={REPORTED}",
            "--leak-check=full",
            "--show-leak-kinds=definite",
            "--errors-for-leak-kinds=definite",
            "--child-silent-after-fork=yes",
            f"--num-callers={CALLS_OF_A_STACK}",
            f"--max-stackframe={STACK_BYTES}",
            f"--main-stacksize={STACK_BYTES}",
            "--xml=yes",
            f"--xml-file={folder / REPORT_FILE}",
        ]

    return Checker(
        "valgrind",
        is_library_sanitized=False,
        # Valgrind slows the code of the tests as much as that of the library, which is optimized in any case.
        variables={"RUST_MIN_STACK": str(STACK_BYTES), "CARGO_PROFILE_DEV_OPT_LEVEL": "2"},
        before=in_folder,
        read=memory_reports.of_valgrind,
        options=f" --suppressions {suppressions}" if suppressions else "",
        when_repeated=["--track-origins=yes"],
    )


CHECKERS = {"sanitizers": sanitizers, "valgrind": valgrind}


@dataclass(frozen=True)
class Test:
    """One test of the conformance workspace."""

    suite: str
    program: run_tests.Program
    name: str
    # About how long it takes without a checker, which slows all tests alike.
    seconds: float = run_tests.SECONDS_OF_ANOTHER_TEST

    @property
    def is_long(self) -> bool:
        return self.seconds > run_tests.SECONDS_OF_ANOTHER_TEST


@dataclass
class Run:
    """A run of the tests under a checker, once each."""

    checker: Checker
    tests: Sequence[Test]
    folder: Path
    findings: Findings
    processes: Processes = field(default_factory=Processes)
    lock: threading.Lock = field(default_factory=threading.Lock)
    stopped: threading.Event = field(default_factory=threading.Event)
    begun: float = field(default_factory=time.monotonic)
    started: dict[int, float] = field(default_factory=dict)
    outcomes: Counter[str] = field(default_factory=Counter)
    broken: list[BaseException] = field(default_factory=list)

    def go(self, jobs: int, report_seconds: float, memory: int) -> None:
        """Runs every test, or as many as there are before the run is stopped."""
        self.waiting = iter(enumerate(self.tests))
        threads = [threading.Thread(target=self.run_tests) for _ in range(jobs)]
        for thread in threads:
            thread.start()
        reported = time.monotonic()
        while any(thread.is_alive() for thread in threads) and not self.stopped.wait(MEMORY_SECONDS):
            self.processes.keep_below(memory)
            if time.monotonic() - reported >= report_seconds:
                reported = time.monotonic()
                self.report()
        if self.stopped.is_set():
            self.processes.stop()
        for thread in threads:
            thread.join()
        random_findings.remove(self.folder / "tests")

    def run_tests(self) -> None:
        """One job: a test after the other."""
        try:
            while not self.stopped.is_set():
                with self.lock:
                    number, test = next(self.waiting, (None, None))
                    if test is None:
                        return
                    self.started[number] = time.monotonic()
                self.run_test(number, test)
                with self.lock:
                    del self.started[number]
        except StoppedError:
            return
        except BaseException as error:
            self.broken.append(error)
            self.stopped.set()
            raise

    def run_test(self, number: int, test: Test) -> None:
        folder = self.folder / "tests" / str(number)
        status, too_large, text = self.start(test, folder)
        reports = self.checker.read(text)
        printed = random_findings.end_of(folder / OUTPUT_FILE)
        repeat = (
            f"python3 tools/run_memory_checks.py {self.checker.name} FOLDER --filter {test.name}{self.checker.options}"
        )
        new = []
        for each in dict.fromkeys(reports):
            check = {"owner": each.owner, "observed": str(each)}
            new.append(self.keep(Case(test.name, check, repeat, f"{text}\n{printed}", in_any_test=True)))
        if status and not reports:
            for check in self.failures(status, too_large, folder / RESULTS_FILE, printed):
                self.keep(Case(test.name, check, repeat, f"{text}\n{printed}"))
        with self.lock:
            self.outcomes[WITH_A_REPORT if reports else FAILED if status else PASSED] += 1
        if any(new) and self.checker.when_repeated:
            said = self.run_again(test, folder / "again")
            for place in filter(None, new):
                (place / "again.txt").write_text(said)
        random_findings.remove(folder)

    def start(self, test: Test, folder: Path, more: Sequence[str] = ()) -> tuple[int, bool, str]:
        """Runs a test under the checker, with more options of it if there are any; gives the exit status, whether
        the test was ended for its memory, and what the checker wrote."""
        folder.mkdir(parents=True)
        command = [test.program.path, "--exact", test.name, "--include-ignored", "--test-threads=1"]
        command = [*self.checker.before(folder), *more, *command]
        variables = {RESULTS_VARIABLE: str(folder / RESULTS_FILE), **SECONDS_FOR_ONE_INPUT}
        status, too_large = self.processes.run(command, test.program.folder, variables, folder / OUTPUT_FILE)
        # The sanitizers add the number of the process to the name of the file.
        written = [path.read_text(errors="replace") for path in sorted(folder.glob(f"{REPORT_FILE}*"))]
        return status, too_large, "\n".join(written)

    def run_again(self, test: Test, folder: Path) -> str:
        """Runs a test with a report once more, and says what came of it."""
        _, too_large, text = self.start(test, folder, self.checker.when_repeated)
        found = "ended for its memory" if too_large else "with a report" if self.checker.read(text) else "without one"
        origins = dict.fromkeys(memory_reports.origins_of_valgrind(text))
        head = f"The test run once more with {' '.join(self.checker.when_repeated)}: {found}."
        return "\n".join([head, "", *origins, "", text])

    def failures(self, status: int, too_large: bool, results: Path, printed: str) -> list[dict[str, object]]:
        """What there is to say of a test that failed without a report of the checker."""
        if too_large:
            return [{"observed": "the test held the most memory when all tests together passed the limit"}]
        if checks := random_findings.failed_checks(results):
            return checks
        return [{"observed": f"no failed check: {random_findings.failure_in(printed, status)}"}]

    def keep(self, case: Case) -> Path | None:
        """Keeps a finding; gives the folder of the case if it is the first of its kind."""
        kind, place = self.findings.add(case)
        if place is None or place.name != random_findings.FIRST_CASE:
            return None
        say(f"FINDING, kind {kind.number}: {case.test}: {case.check['observed']}")
        return place

    def report(self) -> None:
        with self.lock:
            running = [(start, number) for number, start in self.started.items()]
            said = self.said()
        now = time.monotonic()
        text = f"alive {(now - self.begun) / SECONDS_OF_A_MINUTE:.0f} min: {said}, {self.findings.count()}"
        if running:
            start, number = min(running)
            text += f"; now {len(running)} tests, the longest {self.tests[number].name}, {now - start:.0f} s"
        say(text)

    def said(self) -> str:
        done = sum(self.outcomes.values())
        outcomes = ", ".join(f"{self.outcomes[outcome]} {outcome}" for outcome in (PASSED, FAILED, WITH_A_REPORT))
        return f"{done} of {len(self.tests)} tests done: {outcomes}"

    def summary(self) -> str:
        """The outcomes, how many kinds of reports there are of each owner and in how many tests, then the kinds,
        those in the library first."""
        order = (memory_reports.IN_THE_LIBRARY, None, memory_reports.CALLED_BY_THE_LIBRARY, memory_reports.OUTSIDE)
        kinds = sorted(self.findings.kinds.values(), key=lambda kind: order.index(kind.first.check.get("owner")))
        counts = []
        for owner in filter(None, order):
            own = [kind for kind in kinds if kind.first.check.get("owner") == owner]
            tests = set().union(*(kind.tests for kind in own))
            counts.append(f"{owner}: kinds {len(own)}, tests {len(tests)}")
        lines = [kind.line() for kind in kinds] or ["no findings"]
        return "\n".join([f"{self.checker.name}: {self.said()}", f"reports {'; '.join(counts)}", *lines])


def tests_of_the_suites(text: str) -> list[Test] | None:
    """The tests of both suites whose names contain the text, built, the longest first as tests/long-tests.toml has
    them; none if a suite does not build."""
    named = run_tests.long_tests()
    tests = []
    for suite in run_tests.SUITES:
        programs = run_tests.build(suite)
        if programs is None:
            print(f"the tests of the suite {suite} do not build")
            return None
        for program in programs:
            tests += [Test(suite, program, name, named.seconds(program, name)) for name in run_tests.tests_of(program)]
    return sorted((test for test in tests if text in test.name), key=lambda test: -test.seconds)


def is_sanitized(library: Path) -> bool:
    listed = subprocess.run(["nm", "-D", str(library)], capture_output=True, text=True, check=True).stdout
    return SANITIZER_SYMBOL in listed


def read_arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="run_memory_checks.py")
    parser.add_argument("checker", choices=sorted(CHECKERS))
    parser.add_argument("folder", type=Path)
    parser.add_argument("--jobs", type=int, default=len(os.sched_getaffinity(0)))
    parser.add_argument("--filter", default="")
    parser.add_argument("--report-seconds", type=float, default=REPORT_SECONDS)
    parser.add_argument("--memory-gib", type=float, default=MEMORY_GIB)
    parser.add_argument("--suppressions", type=lambda name: Path(name).resolve(strict=True))
    arguments = parser.parse_args(argv)
    if arguments.jobs < 1:
        parser.error("--jobs takes a number of at least 1")
    if arguments.suppressions and arguments.checker != "valgrind":
        parser.error("--suppressions is for valgrind")
    if LIBRARY_VARIABLE not in os.environ:
        parser.error(f"{LIBRARY_VARIABLE} names no library")
    if arguments.folder.exists() and any(arguments.folder.iterdir()):
        parser.error(f"{arguments.folder} is not empty")
    return arguments


def main(argv: list[str] | None = None) -> int:
    arguments = read_arguments(argv)
    folder = arguments.folder.resolve()
    folder.mkdir(parents=True, exist_ok=True)
    checker = valgrind(arguments.suppressions) if arguments.suppressions else CHECKERS[arguments.checker]()
    library = Path(os.environ[LIBRARY_VARIABLE]) / memory_reports.LIBRARY_FILE
    if is_sanitized(library) != checker.is_library_sanitized:
        print(f"{library} is not the build that the checker {checker.name} needs")
        return NOT_STARTED
    os.environ.update(checker.variables)
    os.environ.setdefault(EVENTS_VARIABLE, FEWEST_EVENTS)
    tests = tests_of_the_suites(arguments.filter)
    if not tests:
        print("there is no test to run")
        return NOT_STARTED
    run = Run(checker, tests, folder, Findings(folder / "findings"))
    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, lambda *_: run.stopped.set())
    long_tests = sum(test.is_long for test in tests)
    say(f"{checker.name}: {len(tests)} tests, {long_tests} long ones first, {arguments.jobs} side by side")
    run.go(arguments.jobs, arguments.report_seconds, int(arguments.memory_gib * BYTES_OF_A_GIB))
    outcomes = {outcome: run.outcomes[outcome] for outcome in (PASSED, FAILED, WITH_A_REPORT)}
    random_findings.write_result(folder, {"tests": len(tests), **outcomes})
    print(run.summary(), flush=True)
    if run.broken:
        print(f"the run ended by itself: {run.broken[0]!r}")
        return NOT_STARTED
    if run.outcomes.total() < len(tests):
        return run_tests.STOPPED
    return FOUND if run.findings.kinds else NOTHING_FOUND


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Runs the tests of the conformance workspace, several at once, and says how each one ended.

`cargo test` runs the test programs one after another, and one program holds a few tests, so most
processors wait. This builds the programs once and gives each test a process of its own, as many at
a time as there are jobs: a job takes the next test as soon as its last one has ended.

    CPB_LIBRARY_DIR=DIR python3 tools/run_tests.py [--jobs NUMBER] [--long] [--filter TEXT] [--part PART/PARTS]
    CPB_LIBRARY_DIR=DIR python3 tools/run_tests.py --suite application-protocols [--cipher-suites SUITE ...]

  --jobs    how many tests run at once; without it, one for each processor this process may use
  --long    runs the long tests too, whose names begin with long_; they are started first
  --filter  runs only the tests whose names contain TEXT
  --part    runs one part of the tests chosen, such as 1/3, so that several machines share them: every
            test is in one part, and the parts take about the same time
  --cipher-suites
            runs each test of the application protocols once in each of these cipher suites, such as 0x0001;
            without it, in the first one the library supports. The tests of the core choose theirs themselves

tests/long-tests.toml names the tests that take long. They are started first, the longest before the
others, and one that goes through every cipher suite gets a process for each suite the library supports,
so that the suites run side by side; the test goes through the same suites as it does in one process.

It prints for each test, once it has ended, what `cargo test` prints for a program with that test
alone, and at the end the tests that took the longest, with the time they waited for the library and for
the captured devices, those that failed, how many it ran and how many it left out. The exit status
is that of `cargo test`: 0 if every test passed, 101 if one did not.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import math
import os
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
LONG_TESTS = TESTS / "long-tests.toml"
INTERFACE = ROOT / "docs" / "spec" / "api.toml"
BUILD = ("cargo", "test", "--no-run", "--message-format=json-render-diagnostics")
# The packages of each suite: a library of include/cpb.h alone does not link the tests of the
# application protocols.
CORE_SUITE = "core"
SUITES = {
    CORE_SUITE: ("cpb-conformance", "cpb-simulator", "cpb-sys"),
    "application-protocols": ("cpb-application-protocols-tests", "cpb-application-protocols-sys"),
}
LONG_TEST = "long_"
# The folder of the library, as the build of the tests takes it, and the library in it.
LIBRARY_FOLDER = "CPB_LIBRARY_DIR"
LIBRARY = "libcpb.so"
# The variables by which a test goes through one cipher suite alone and by which it says where its time went.
ONLY_SUITE = "CPB_CONFORMANCE_ONLY_SUITE"
TIMES_LOG = "CPB_TIMES_LOG"
# About the seconds a test takes that tests/long-tests.toml does not name.
SECONDS_OF_ANOTHER_TEST = 2
# The table at the end names the tests that took this many seconds or more.
LISTED_FROM = 5
HEAD_OF_THE_TABLE = "the longest tests, in seconds: in all, in the library, in the captured devices"
LISTED_TEST = ": test"
# The exit statuses of a test program and of `cargo test`.
ALL_PASSED = 0
SOME_FAILED = 101
# The exit status of a program that was stopped by hand: that of a shell for a signal.
SIGNAL_STATUS = 128
STOPPED = SIGNAL_STATUS + signal.SIGINT


@dataclass(frozen=True)
class Program:
    """A test program Cargo built: where it is, the folder it runs in and its name in the output."""

    path: str
    folder: Path
    name: str


def test_program(message: dict[str, object]) -> Program | None:
    """The test program a message of Cargo tells of, if it tells of one."""
    if message.get("reason") != "compiler-artifact" or not message["executable"] or not message["profile"]["test"]:
        return None
    folder = Path(message["manifest_path"]).parent
    source = Path(message["target"]["src_path"]).relative_to(folder)
    unit = "" if "test" in message["target"]["kind"] else "unittests "
    return Program(message["executable"], folder, f"{unit}{source}")


def build_command(suite: str) -> list[str]:
    return [*BUILD, *(f"--package={package}" for package in SUITES[suite])]


def test_programs(output: str) -> list[Program]:
    """The test programs that the output of Cargo tells of."""
    programs = (test_program(json.loads(line)) for line in output.splitlines() if line.startswith("{"))
    return [program for program in programs if program]


def build(suite: str) -> list[Program] | None:
    """Builds the test programs of a suite; none if they do not build, with what Cargo said already printed."""
    built = subprocess.run(build_command(suite), cwd=TESTS, stdout=subprocess.PIPE, text=True, check=False)
    if built.returncode:
        return None
    return test_programs(built.stdout)


def tests_of(program: Program) -> list[str]:
    """The names of the tests in a program, those marked as ignored among them."""
    listed = subprocess.run(
        [program.path, "--list", "--format", "terse"], cwd=program.folder, capture_output=True, text=True, check=True
    )
    return [line.removesuffix(LISTED_TEST) for line in listed.stdout.splitlines() if line.endswith(LISTED_TEST)]


def is_long(test: str) -> bool:
    return test.rsplit("::", 1)[-1].startswith(LONG_TEST)


def is_chosen(test: str, long_too: bool, text: str) -> bool:
    return text in test and (long_too or not is_long(test))


@dataclass(frozen=True)
class Task:
    """A test for one process: with a cipher suite, the test goes through that suite alone."""

    program: Program
    test: str
    cipher_suite: str | None = None
    # About how long it takes; infinite for a long test that has not been measured, which starts first.
    seconds: float = SECONDS_OF_ANOTHER_TEST

    @property
    def name(self) -> str:
        suite = f" (cipher suite {self.cipher_suite})" if self.cipher_suite else ""
        return f"{self.program.name}::{self.test}{suite}"


@dataclass(frozen=True)
class LongTests:
    """What tests/long-tests.toml says: the seconds of a test by its name, and by cipher suite too where each suite
    has a process of its own."""

    each_suite_apart: Mapping[str, Mapping[str, float]] = field(default_factory=dict)
    whole: Mapping[str, float] = field(default_factory=dict)

    def seconds(self, program: Program, test: str) -> float:
        """About how long one process takes for the whole test."""
        name = f"{program.name}::{test}"
        if by_suite := self.each_suite_apart.get(name):
            return sum(by_suite.values())
        return self.whole.get(name, math.inf if is_long(test) else SECONDS_OF_ANOTHER_TEST)

    def tasks(self, program: Program, test: str, cipher_suites: list[str]) -> list[Task]:
        """The processes of one test, for a library that supports `cipher_suites`."""
        by_suite = self.each_suite_apart.get(f"{program.name}::{test}")
        if by_suite is None or len(cipher_suites) <= 1:
            return [Task(program, test, None, self.seconds(program, test))]
        return [Task(program, test, suite, by_suite.get(suite, SECONDS_OF_ANOTHER_TEST)) for suite in cipher_suites]


def tasks_in(chosen: list[tuple[Program, str]], cipher_suites: list[str]) -> list[Task]:
    """A process for each test in each of `cipher_suites`."""
    return [Task(program, test, suite) for suite in cipher_suites for program, test in chosen]


def long_tests() -> LongTests:
    return LongTests(**tomllib.loads(LONG_TESTS.read_text(encoding="utf-8")))


def supported_cipher_suites(folder: str | None) -> list[str]:
    """The cipher suites that the library in `folder` supports, as cpb_get_suite_lengths says, each as a test
    takes it, such as 0x0002; none without a library that this process can load."""
    path = Path(folder or "") / LIBRARY
    if not folder or not path.is_file():
        return []
    interface = tomllib.loads(INTERFACE.read_text(encoding="utf-8"))
    structures = {structure["name"]: structure["fields"] for structure in interface["struct"]}
    enumerations = {enumeration["name"]: enumeration["values"] for enumeration in interface["enum"]}
    lengths_type = ctypes.c_uint32 * len(structures["cpb_suite_lengths"])
    ok = next(each["value"] for each in enumerations["cpb_status"] if each["name"] == "CPB_STATUS_OK")
    library = ctypes.CDLL(str(path.resolve()))
    supported = []
    for each in enumerations["cpb_cipher_suite"]:
        # The first field is the size of the structure (docs/spec/api.md, Section 2.3).
        lengths = lengths_type(ctypes.sizeof(lengths_type))
        if library.cpb_get_suite_lengths(ctypes.c_uint32(each["value"]), ctypes.byref(lengths)) == ok:
            supported.append(f"0x{each['value']:04X}")
    return supported


def longest_first(tasks: list[Task]) -> list[Task]:
    """The same tasks with the long ones first, so that the last of them does not run alone at the end."""
    return sorted(tasks, key=lambda task: -task.seconds)


@dataclass(frozen=True)
class Part:
    """One of `parts` parts of the tests; the first part has the number 1."""

    number: int
    parts: int


def part(text: str) -> Part:
    """Reads the part that --part names, such as 1/3."""
    number, slash, parts = text.partition("/")
    if not (slash and number.isdecimal() and parts.isdecimal() and 1 <= int(number) <= int(parts)):
        message = f"{text} names no part, such as 1/3"
        raise argparse.ArgumentTypeError(message)
    return Part(int(number), int(parts))


def tasks_of_part(tasks: list[Task], chosen: Part) -> list[Task]:
    """The tasks of one part. Each task goes to the part that has the least to do so far, the longest first; they are
    ordered by name before that, since the order Cargo builds the programs in is not fixed."""
    ordered = longest_first(sorted(tasks, key=lambda task: (str(task.program.folder), task.name)))
    # A long test that has not been measured counts as the longest one that has.
    longest = max((task.seconds for task in ordered if math.isfinite(task.seconds)), default=1)
    parts: list[list[Task]] = [[] for _ in range(chosen.parts)]
    loads = [0.0] * chosen.parts
    for task in ordered:
        least = loads.index(min(loads))
        parts[least].append(task)
        loads[least] += min(task.seconds, longest)
    return parts[chosen.number - 1]


def report(program: Program, test: str, status: int, output: str) -> str:
    """What is printed of a test that ended. A program that did not live to report its test, such as
    one that crashed, gets the lines of a failed test, and no line with a result of the program."""
    lines = [f"     Running {program.name} ({program.path})", output.rstrip("\n")]
    if status not in {ALL_PASSED, SOME_FAILED}:
        end = f"signal {-status}" if status < 0 else f"status {status}"
        lines += [f"test {test} ... FAILED", "", "failures:", "", f"---- {test} stdout ----"]
        lines += [f"the test program ended with {end}", "", "failures:", f"    {test}"]
    return "\n".join([*lines, ""])


def run(program: Program, test: str, variables: Mapping[str, str] | None = None) -> tuple[int, str]:
    """Runs one test in a process of its own, with `variables` added to those of this process; gives the exit
    status and what is printed of it."""
    ended = subprocess.run(
        [program.path, "--exact", test, "--include-ignored", "--test-threads=1"],
        cwd=program.folder,
        env={**os.environ, **(variables or {})},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    output = ended.stdout.decode(errors="replace")
    return ended.returncode, report(program, test, ended.returncode, output)


@dataclass
class Times:
    """Where the time of a test went, in seconds."""

    whole: float = 0
    library: float = 0
    captured_devices: float = 0

    def add(self, line: Mapping[str, float]) -> None:
        self.whole += line["all"]
        self.library += line["library"]
        self.captured_devices += line["captured_devices"]

    def __str__(self) -> str:
        return f"{self.whole:9.1f} {self.library:9.1f} {self.captured_devices:9.1f}"


@dataclass
class Ended:
    """A task that ended: its exit status, what is printed of it and its times, in all and by cipher suite."""

    task: Task
    status: int
    text: str
    times: Times
    by_suite: dict[str, Times]


def run_task(task: Task) -> Ended:
    with tempfile.TemporaryDirectory() as folder:
        log = Path(folder) / "times.jsonl"
        variables = {TIMES_LOG: str(log)}
        if task.cipher_suite:
            variables[ONLY_SUITE] = task.cipher_suite
        begin = time.monotonic()
        status, text = run(task.program, task.test, variables)
        seconds = time.monotonic() - begin
        lines = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    times, by_suite = Times(), {}
    for line in map(json.loads, lines):
        times.add(line)
        if line["suite"]:
            by_suite.setdefault(line["suite"], Times()).add(line)
    times.whole = seconds
    return Ended(task, status, text, times, by_suite)


def table_of_times(ended: list[Ended]) -> list[str]:
    """The tests that took the longest: for each the seconds it took, those in which it waited for the library and
    for the captured devices, and the same for each cipher suite of a test that went through several."""
    lines = [HEAD_OF_THE_TABLE]
    listed = [each for each in ended if each.times.whole >= LISTED_FROM]
    for each in sorted(listed, key=lambda each: -each.times.whole):
        lines.append(f"{each.times} {each.task.name}")
        if len(each.by_suite) > 1:
            lines += [f"{times}     cipher suite {suite}" for suite, times in sorted(each.by_suite.items())]
    every = Times()
    for each in ended:
        every.whole += each.times.whole
        every.library += each.times.library
        every.captured_devices += each.times.captured_devices
    return [*lines, f"{every} all tests"]


def run_all(tasks: list[Task], jobs: int) -> int:
    """Runs the tasks, `jobs` at once, and prints each as it ends, whole, and at the end the times of the longest and
    the names of those that failed; gives the exit status."""
    done: list[Ended] = []
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        running = [pool.submit(run_task, task) for task in tasks]
        try:
            for future in as_completed(running):
                ended = future.result()
                print(ended.text, flush=True)
                done.append(ended)
        except KeyboardInterrupt:
            pool.shutdown(cancel_futures=True)
            return STOPPED
    failed = sorted(ended.task.name for ended in done if ended.status)
    print("\n".join([*table_of_times(done), *(f"failed: {name}" for name in failed)]))
    return SOME_FAILED if failed else ALL_PASSED


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--jobs", type=int, default=len(os.sched_getaffinity(0)))
    parser.add_argument("--suite", choices=sorted(SUITES), default=CORE_SUITE)
    parser.add_argument("--long", action="store_true")
    parser.add_argument("--filter", default="")
    parser.add_argument("--part", type=part)
    parser.add_argument("--cipher-suites", nargs="+", default=[], metavar="SUITE")
    arguments = parser.parse_args(argv)
    if arguments.jobs < 1:
        parser.error("--jobs takes a number of at least 1")
    if arguments.cipher_suites and arguments.suite == CORE_SUITE:
        parser.error("--cipher-suites is for the tests of the application protocols: those of the core choose theirs")
    cipher_suites = supported_cipher_suites(os.environ.get(LIBRARY_FOLDER))
    if missing := [suite for suite in arguments.cipher_suites if suite not in cipher_suites]:
        parser.error(f"the library does not support {', '.join(missing)}, only {', '.join(cipher_suites) or 'none'}")
    programs = build(arguments.suite)
    if programs is None:
        return SOME_FAILED
    tests = [(program, test) for program in programs for test in tests_of(program)]
    chosen = [(program, test) for program, test in tests if is_chosen(test, arguments.long, arguments.filter)]
    if arguments.cipher_suites:
        tasks = tasks_in(chosen, arguments.cipher_suites)
    else:
        named = long_tests()
        tasks = [task for program, test in chosen for task in named.tasks(program, test, cipher_suites)]
    if arguments.part:
        tasks = tasks_of_part(tasks, arguments.part)
        if not tasks:
            print(f"part {arguments.part.number} of {arguments.part.parts} has no test")
            return SOME_FAILED
        chosen = list({(task.program, task.test): None for task in tasks})
    status = run_all(longest_first(tasks), arguments.jobs)
    print(f"tests run: {len(chosen)}")
    print(f"tests left out: {len(tests) - len(chosen)}")
    return status


if __name__ == "__main__":
    sys.exit(main())

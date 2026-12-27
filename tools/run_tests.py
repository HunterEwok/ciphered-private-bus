#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Runs the tests of the conformance workspace, several at once, and says how each one ended.

`cargo test` runs the test programs one after another, and one program holds a few tests, so most
processors wait. This builds the programs once and gives each test a process of its own, as many at
a time as there are jobs: a job takes the next test as soon as its last one has ended.

    CPB_LIBRARY_DIR=DIR python3 tools/run_tests.py [--jobs NUMBER] [--long] [--filter TEXT] [--part PART/PARTS]

  --jobs    how many tests run at once; without it, one for each processor this process may use
  --long    runs the long tests too, whose names begin with long_; they are started first
  --filter  runs only the tests whose names contain TEXT
  --part    runs one part of the tests chosen, such as 1/3, so that several machines share them: every
            test is in one part, and the parts differ by at most one test

It prints for each test, once it has ended, what `cargo test` prints for a program with that test
alone, and at the end the tests that failed, how many it ran and how many it left out. The exit status
is that of `cargo test`: 0 if every test passed, 101 if one did not.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

TESTS = Path(__file__).resolve().parents[1] / "tests"
BUILD = ("cargo", "test", "--no-run", "--message-format=json-render-diagnostics")
# The packages of each suite: a library of include/cpb.h alone does not link the tests of the
# application protocols.
CORE_SUITE = "core"
SUITES = {
    CORE_SUITE: ("cpb-conformance", "cpb-simulator", "cpb-sys"),
    "application-protocols": ("cpb-application-protocols-tests", "cpb-application-protocols-sys"),
}
LONG_TEST = "long_"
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


def long_ones_first(tests: list[tuple[Program, str]]) -> list[tuple[Program, str]]:
    """The same tests with the long ones first, so that the last of them does not run alone at the end."""
    return sorted(tests, key=lambda each: not is_long(each[1]))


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


def tests_of_part(tests: list[tuple[Program, str]], chosen: Part) -> list[tuple[Program, str]]:
    """The tests of one part. The tests of one program take about the same time, so they are dealt out in
    turn; they are ordered by name first, since the order Cargo builds the programs in is not fixed."""
    ordered = sorted(tests, key=lambda test: (str(test[0].folder), test[0].name, test[1]))
    return ordered[chosen.number - 1 :: chosen.parts]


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


def run_all(tests: list[tuple[Program, str]], jobs: int) -> int:
    """Runs the tests, `jobs` at once, and prints each as it ends, whole, and those that failed once more at the
    end; gives the exit status."""
    failed: list[str] = []
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        running = {pool.submit(run, program, test): f"{program.name}::{test}" for program, test in tests}
        try:
            for ended in as_completed(running):
                test_status, text = ended.result()
                print(text, flush=True)
                if test_status:
                    failed.append(running[ended])
        except KeyboardInterrupt:
            pool.shutdown(cancel_futures=True)
            return STOPPED
    for test in sorted(failed):
        print(f"failed: {test}")
    return SOME_FAILED if failed else ALL_PASSED


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--jobs", type=int, default=len(os.sched_getaffinity(0)))
    parser.add_argument("--suite", choices=sorted(SUITES), default=CORE_SUITE)
    parser.add_argument("--long", action="store_true")
    parser.add_argument("--filter", default="")
    parser.add_argument("--part", type=part)
    arguments = parser.parse_args(argv)
    if arguments.jobs < 1:
        parser.error("--jobs takes a number of at least 1")
    programs = build(arguments.suite)
    if programs is None:
        return SOME_FAILED
    tests = [(program, test) for program in programs for test in tests_of(program)]
    chosen = [(program, test) for program, test in tests if is_chosen(test, arguments.long, arguments.filter)]
    if arguments.part:
        chosen = tests_of_part(chosen, arguments.part)
        if not chosen:
            print(f"part {arguments.part.number} of {arguments.part.parts} has no test")
            return SOME_FAILED
    status = run_all(long_ones_first(chosen), arguments.jobs)
    print(f"tests run: {len(chosen)}")
    print(f"tests left out: {len(tests) - len(chosen)}")
    return status


if __name__ == "__main__":
    sys.exit(main())

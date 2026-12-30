#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Runs the fuzzers of the conformance workspace and the fuzz targets of tools/fuzz until it is stopped.

    CPB_LIBRARY_DIR=DIR python3 tools/run_random_tests.py FOLDER [--seed NUMBER] [--jobs NUMBER]
        [--corpus FOLDER] [--without-targets] [--report-seconds NUMBER] [--memory-gib NUMBER]

DIR holds a library with the core and the application protocols, as for tools/run_suite_fuzzers.py. FOLDER is
new or empty and receives what the run finds. The run ends at Ctrl-C or at SIGTERM, with every process it
started, and prints its summary then.

Each fuzzer and each target runs in rounds, and as many rounds run side by side as there are jobs, also
several of one fuzzer. tools/random_shares.py says which part of the time each gets, and the next round goes to
the one that is furthest behind its part; the runs of a whole group get most, each in one cipher suite at a time.
Each round has other inputs: its seed comes from the seed of the run, the name of the fuzzer and the number of the
round, so that a run with the same seed gives the same rounds again. The targets keep the inputs that reach new code in
the corpus folder, FOLDER/corpus without --corpus, from which the next run goes on.

A finding ends its round and not the run. Findings of one check that differ only in
their numbers, in the changes that made an input or in the state it met are one kind. The folder
FOLDER/findings/kind-N keeps the first cases of a kind, each with what was expected and observed, the command
that repeats it, the end of the output, the input of a target, and what a second run of the same inputs gave;
later cases are counted. FOLDER/findings/kinds.txt lists the kinds, kinds.json does for a program, and
FOLDER/result.json has the seed, the rounds and the inputs of the run, and for each fuzzer its rounds, inputs and
seconds. FOLDER/counts.json has what the runs of a group came to (CPB_FUZZ_TALLY, tests/README.md), by fuzzer.

--report-seconds  how often a line says how far the run is
--memory-gib      the memory that all rounds may hold together: above it the largest process is ended, which
                  is a finding of its round
--without-targets leaves out the targets of tools/fuzz, which need cargo-fuzz and a nightly toolchain

The exit status is 0 if nothing was found, 1 if something was, and 2 if the run did not start.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import random_counts
import random_findings
import random_shares
import run_fuzzers
import run_suite_fuzzers
import run_tests
from process_groups import BYTES_OF_A_GIB, Processes, StoppedError, say
from random_counts import Counts
from random_findings import Case, Findings

NOTHING_FOUND, FOUND, NOT_STARTED = 0, 1, 2
REPORT_SECONDS = 180
MEMORY_GIB = 32
# How often the memory of the rounds is measured.
MEMORY_SECONDS = 2
SECONDS_OF_A_MINUTE = 60
# One round of a target. It then starts again from the corpus, to which the rounds beside it have added.
SECONDS_OF_A_TARGET_ROUND = 300
# On a machine with other work, a call that waits for a processor is no finding.
SECONDS_FOR_ONE_INPUT = "60"
INPUT_SECONDS_VARIABLE = "CPB_FUZZ_INPUT_SECONDS"
PROGRESS_VARIABLE = "CPB_FUZZ_PROGRESS"
RESULTS_VARIABLE = "CPB_RESULTS_LOG"
LIBRARY_VARIABLE = "CPB_LIBRARY_DIR"
# The further libraries of a group: with others, the same seed plays another life.
MEMBER_LIBRARIES_VARIABLE = "CPB_MEMBER_LIBRARIES"
# The counts of a round, in its folder.
TALLY_FILE = "tally.json"
# The seed of libFuzzer has 32 bits, and 0 asks for one of its own.
LARGEST_TARGET_SEED = 0xFFFF_FFFF


def seconds_for_one_input() -> str:
    """The longest a call on one input may take, by the clock: CPB_FUZZ_INPUT_SECONDS, if it is set."""
    return os.environ.get(INPUT_SECONDS_VARIABLE, SECONDS_FOR_ONE_INPUT)


@dataclass
class Work:
    """A fuzzer or a target, and what its rounds have given so far."""

    name: str
    share: float = 1
    rounds: int = 0
    inputs: int = 0
    seconds: float = 0
    started: dict[int, float] = field(default_factory=dict)
    counts: Counts = field(default_factory=dict)

    @property
    def test(self) -> str:
        """What its findings are called."""
        return self.name

    def time_so_far(self, now: float) -> float:
        return self.seconds + sum(now - start for start in self.started.values())

    def progress(self, now: float) -> float:
        """How far it is: the work whose time is the least for its share comes next."""
        return self.time_so_far(now) / self.share

    def play(self, number: int, run: Run, folder: Path) -> tuple[int, list[Case]]:
        """Plays the round with this number, whose files go to `folder`; gives its inputs and its findings."""
        raise NotImplementedError

    def inputs_so_far(self, folder: Path) -> int:
        """The inputs that a round which is not at its end has given, by its files."""
        raise NotImplementedError

    def cases_so_far(self, number: int, run: Run, folder: Path) -> list[Case]:
        """What a round found that was ended before its end, by its files."""
        del number, run, folder
        return []


@dataclass
class SuiteFuzzer(Work):
    """A fuzzer of the conformance workspace."""

    suite: str = ""
    program: run_tests.Program | None = None
    part: random_shares.Part | None = None

    @property
    def test(self) -> str:
        return self.name.removesuffix(f" {self.part.suite}") if self.part else self.name

    def variables(self, seed: int) -> dict[str, str]:
        """The variables that make the round with this seed."""
        of_a_round = run_suite_fuzzers.variables(seed)
        return of_a_round | self.of_its_suite(self.part.inputs) if self.part else of_a_round

    def of_its_suite(self, inputs: int | None = None) -> dict[str, str]:
        if self.part is None:
            return {}
        given = {} if inputs is None else {run_suite_fuzzers.INPUTS_VARIABLE: str(inputs)}
        return {run_tests.ONLY_SUITE: self.part.suite, **given}

    def start(self, run: Run, folder: Path, variables: Mapping[str, str]) -> tuple[int, bool, list[dict[str, object]]]:
        """Runs the fuzzer; gives its exit status, whether it was ended for its memory, and its failed checks."""
        results = folder / "results.jsonl"
        results.unlink(missing_ok=True)
        files = {
            RESULTS_VARIABLE: str(results),
            PROGRESS_VARIABLE: str(folder / "progress.txt"),
            random_counts.TALLY_VARIABLE: str(folder / TALLY_FILE),
        }
        command = [self.program.path, "--exact", self.test, "--include-ignored", "--test-threads=1"]
        status, too_large = run.processes.run(
            command,
            self.program.folder,
            {INPUT_SECONDS_VARIABLE: seconds_for_one_input(), **files, **variables},
            folder / "output.txt",
        )
        return status, too_large, random_findings.failed_checks(results) if status else []

    def play(self, number: int, run: Run, folder: Path) -> tuple[int, list[Case]]:
        variables = self.variables_of(number, run)
        status, too_large, checks = self.start(run, folder, variables)
        inputs = self.inputs_so_far(folder)
        if not status:
            return inputs, []
        output = random_findings.end_of(folder / "output.txt")
        if too_large:
            checks = [{"observed": "the round held the most memory when all rounds together passed the limit"}]
        elif not checks:
            checks = [{"observed": f"no failed check: {random_findings.failure_in(output, status)}"}]
        return inputs, self.cases_of(checks, variables, output)

    def variables_of(self, number: int, run: Run) -> dict[str, str]:
        return self.variables(run_suite_fuzzers.seed_of_round(run.seed, self.name, number))

    def cases_of(self, checks: list[dict[str, object]], variables: dict[str, str], output: str) -> list[Case]:
        cases = []
        for check in random_findings.without_repeats(checks):
            told = random_findings.variables_in(str(check["observed"]))
            asked = self.of_its_suite() | told if told else variables
            cases.append(Case(self.test, check, self.command(asked), output, variables=asked))
        return cases

    def cases_so_far(self, number: int, run: Run, folder: Path) -> list[Case]:
        checks = random_findings.failed_checks(folder / "results.jsonl")
        return self.cases_of(checks, self.variables_of(number, run), random_findings.end_of(folder / "output.txt"))

    def inputs_so_far(self, folder: Path) -> int:
        return random_findings.inputs_given(folder / "progress.txt")

    def command(self, variables: Mapping[str, str]) -> str:
        further = os.environ.get(MEMBER_LIBRARIES_VARIABLE)
        libraries = {MEMBER_LIBRARIES_VARIABLE: further} if further else {}
        settings = " ".join(f"{name}={text}" for name, text in {**libraries, **variables}.items())
        return f"{settings} python3 tools/run_tests.py --suite {self.suite} --filter {self.test}"

    def play_again(self, case: Case, run: Run, folder: Path) -> str:
        """Gives the same inputs once more, and says what came of it."""
        status, _, checks = self.start(run, folder, case.variables)
        found = "failed again" if status else "did NOT fail again"
        told = [str(check["observed"]) for check in checks]
        return "\n".join([f"The same inputs {found}.", "", *told, "", random_findings.end_of(folder / "output.txt")])


@dataclass
class Target(Work):
    """A fuzz target of tools/fuzz."""

    def play(self, number: int, run: Run, folder: Path) -> tuple[int, list[Case]]:
        corpus, seeds, inputs = run.corpus / self.name, run.folder / "seeds" / self.name, folder / "inputs"
        inputs.mkdir()
        seed = run_suite_fuzzers.seed_of_round(run.seed, self.name, number) % LARGEST_TARGET_SEED + 1
        options = [
            f"-max_total_time={SECONDS_OF_A_TARGET_ROUND}",
            f"-timeout={seconds_for_one_input()}",
            f"-artifact_prefix={inputs}{os.sep}",
            f"-seed={seed}",
            "-print_final_stats=1",
        ]
        command = run_fuzzers.cargo_fuzz("run", self.name, str(corpus), str(seeds), "--", *options)
        status, _ = run.processes.run(command, run_fuzzers.ROOT, {}, folder / "output.txt")
        printed = (folder / "output.txt").read_text(errors="replace")
        found = run_fuzzers.result_of(self.name, status, printed, list(inputs.iterdir()))
        if not status:
            return found.inputs, []
        check = {"observed": random_findings.failure_in(printed, status)}
        output = random_findings.end_of(folder / "output.txt")
        repeat = f"cargo +nightly fuzz run --fuzz-dir tools/fuzz {self.name}"
        if not found.findings:
            return found.inputs, [Case(self.name, check, f"{repeat} -- -seed={seed}", output)]
        cases = [Case(self.name, check, f"{repeat} {path.name}", output, input=path) for path in found.findings]
        return found.inputs, cases

    def inputs_so_far(self, folder: Path) -> int:
        return random_findings.inputs_of_a_target(folder / "output.txt")


@dataclass
class Run:
    """A run of all works until it is stopped."""

    works: Sequence[Work]
    seed: int
    folder: Path
    corpus: Path
    findings: Findings
    processes: Processes = field(default_factory=Processes)
    lock: threading.Lock = field(default_factory=threading.Lock)
    stopped: threading.Event = field(default_factory=threading.Event)
    begun: float = field(default_factory=time.monotonic)
    broken: list[BaseException] = field(default_factory=list)

    def go(self, jobs: int, report_seconds: float, memory: int) -> None:
        """Plays rounds until the run is stopped."""
        threads = [threading.Thread(target=self.play_rounds) for _ in range(jobs)]
        for thread in threads:
            thread.start()
        reported = time.monotonic()
        while not self.stopped.wait(MEMORY_SECONDS):
            self.processes.keep_below(memory)
            if time.monotonic() - reported >= report_seconds:
                reported = time.monotonic()
                self.report()
        self.processes.stop()
        for thread in threads:
            thread.join()
        random_findings.remove(self.folder / "rounds")

    def play_rounds(self) -> None:
        """One job: a round after the other."""
        try:
            while not self.stopped.is_set():
                self.play_round()
        except StoppedError:
            return
        except BaseException as error:
            # A job that fails on its own files would leave the others running for days with fewer jobs.
            self.broken.append(error)
            self.stopped.set()
            raise

    def play_round(self) -> None:
        with self.lock:
            now = time.monotonic()
            work = min(self.works, key=lambda each: (each.progress(now), len(each.started)))
            number = work.rounds + len(work.started)
            work.started[number] = now
        folder = self.folder_of(work, number)
        folder.mkdir(parents=True)
        try:
            inputs, cases = work.play(number, self, folder)
        except StoppedError:
            # The round is not at its end, but its inputs were given.
            self.count(work, number, work.inputs_so_far(folder), folder, is_complete=False)
            for case in work.cases_so_far(number, self, folder):
                self.findings.add(case)
            raise
        self.count(work, number, inputs, folder, is_complete=True)
        for case in cases:
            self.keep(work, case, folder)
        random_findings.remove(folder)

    def count(self, work: Work, number: int, inputs: int, folder: Path, *, is_complete: bool) -> None:
        """Adds what a round gave and came to, at its end or when it was ended. A round leaves those that run and
        joins those that are done in one step: the number of the next round is taken from both."""
        counts = random_counts.read(folder / TALLY_FILE)
        with self.lock:
            work.seconds += time.monotonic() - work.started.pop(number)
            work.inputs += inputs
            work.rounds += int(is_complete)
            work.counts = random_counts.together(work.counts, counts)

    def folder_of(self, work: Work, number: int) -> Path:
        return self.folder / "rounds" / f"{work.name.replace(' ', '-')}-{number}"

    def keep(self, work: Work, case: Case, folder: Path) -> None:
        kind, place = self.findings.add(case)
        if place is None:
            return
        if place.name == random_findings.FIRST_CASE:
            say(f"FINDING, kind {kind.number}: {case.test}: {case.check['observed']}")
        if isinstance(work, SuiteFuzzer) and case.variables:
            (place / "again.txt").write_text(work.play_again(case, self, folder))

    def report(self) -> None:
        with self.lock:
            rounds = sum(work.rounds for work in self.works)
            inputs = sum(work.inputs for work in self.works)
            inputs += sum(
                work.inputs_so_far(self.folder_of(work, number)) for work in self.works for number in work.started
            )
            running = [(start, work.name) for work in self.works for start in work.started.values()]
        now = time.monotonic()
        minutes = (now - self.begun) / SECONDS_OF_A_MINUTE
        text = f"alive {minutes:.0f} min: {rounds} rounds done, {inputs} inputs given, {self.findings.count()}"
        if running:
            start, name = min(running)
            fuzzers = len({each for _, each in running})
            text += f"; now {len(running)} rounds of {fuzzers} fuzzers, the longest {name}, {now - start:.0f} s"
        say(text)

    def summary(self) -> str:
        now = time.monotonic()
        lines = [f"{'fuzzer':<48}{'rounds':>9}{'inputs':>16}{'processor min':>15}{'findings':>10}"]
        for work in self.works:
            found = self.findings.of_test(work.test)
            minutes = work.time_so_far(now) / SECONDS_OF_A_MINUTE
            lines.append(f"{work.name:<48}{work.rounds:>9}{work.inputs:>16}{minutes:>15.0f}{found:>10}")
        return "\n".join([*lines, *self.findings.listed()])


def suite_works() -> list[Work] | None:
    """The fuzzers of both suites, built; none if those of a suite do not build or there are none."""
    cipher_suites = run_tests.supported_cipher_suites(os.environ.get(LIBRARY_VARIABLE))
    works: list[Work] = []
    others: list[Work] = []
    for suite in run_tests.SUITES:
        found = run_suite_fuzzers.fuzzers_of(suite)
        if not found:
            print(f"the suite {suite} gave no fuzzer to run")
            return None
        for fuzzer in found:
            parts = random_shares.by_suite(fuzzer.test, cipher_suites)
            works += [
                SuiteFuzzer(f"{fuzzer.test} {part.suite}", part.share, suite=suite, program=fuzzer.program, part=part)
                for part in parts
            ]
            if not parts:
                others.append(SuiteFuzzer(fuzzer.test, suite=suite, program=fuzzer.program))
    for other in others:
        other.share = random_shares.OTHER_FUZZERS / len(others)
    return works + others


def target_works(folder: Path, corpus: Path) -> list[Work] | None:
    """The fuzz targets, built, each with a corpus that holds only the inputs it needs; none if they do not
    build."""
    if subprocess.run(run_fuzzers.cargo_fuzz("build"), cwd=run_fuzzers.ROOT, check=False).returncode:
        print("the targets of tools/fuzz do not build")
        return None
    run_fuzzers.write_seeds(folder / "seeds")
    for target in run_fuzzers.TARGETS:
        (corpus / target).mkdir(parents=True, exist_ok=True)
        if any((corpus / target).iterdir()):
            say(f"leaving in the corpus of {target} only the inputs that reach something the others do not")
            command = run_fuzzers.cargo_fuzz("cmin", target, str(corpus / target))
            if subprocess.run(command, cwd=run_fuzzers.ROOT, capture_output=True, check=False).returncode:
                say(f"the corpus of {target} stays as it is: cargo fuzz cmin failed")
    share = random_shares.TARGETS / len(run_fuzzers.TARGETS)
    return [Target(name=target, share=share) for target in run_fuzzers.TARGETS]


def read_arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="run_random_tests.py")
    parser.add_argument("folder", type=Path)
    parser.add_argument("--seed", type=int, default=time.time_ns())
    parser.add_argument("--jobs", type=int, default=len(os.sched_getaffinity(0)))
    parser.add_argument("--corpus", type=Path)
    parser.add_argument("--without-targets", action="store_true")
    parser.add_argument("--report-seconds", type=float, default=REPORT_SECONDS)
    parser.add_argument("--memory-gib", type=float, default=MEMORY_GIB)
    arguments = parser.parse_args(argv)
    if arguments.jobs < 1:
        parser.error("--jobs takes a number of at least 1")
    if LIBRARY_VARIABLE not in os.environ:
        parser.error(f"{LIBRARY_VARIABLE} names no library")
    if arguments.folder.exists() and any(arguments.folder.iterdir()):
        parser.error(f"{arguments.folder} is not empty")
    return arguments


def main(argv: list[str] | None = None) -> int:
    arguments = read_arguments(argv)
    folder = arguments.folder.resolve()
    corpus = (arguments.corpus or folder / "corpus").resolve()
    folder.mkdir(parents=True, exist_ok=True)
    works = suite_works()
    if works is not None and not arguments.without_targets:
        targets = target_works(folder, corpus)
        works = None if targets is None else works + targets
    if works is None:
        return NOT_STARTED
    run = Run(works, arguments.seed, folder, corpus, Findings(folder / "findings"))
    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, lambda *_: run.stopped.set())
    say(f"seed {arguments.seed}, {arguments.jobs} rounds side by side of {len(works)} fuzzers")
    run.go(arguments.jobs, arguments.report_seconds, int(arguments.memory_gib * BYTES_OF_A_GIB))
    totals = {"rounds": sum(work.rounds for work in works), "inputs": sum(work.inputs for work in works)}
    by_fuzzer = {
        work.name: {"rounds": work.rounds, "inputs": work.inputs, "seconds": round(work.seconds)} for work in works
    }
    random_findings.write_result(folder, {"seed": arguments.seed, **totals, "fuzzers": by_fuzzer})
    counts = {work.name: work.counts for work in works if work.counts}
    (folder / random_counts.COUNTS_FILE).write_text(json.dumps(counts) + "\n")
    print(run.summary(), flush=True)
    if run.broken:
        print(f"the run ended by itself: {run.broken[0]!r}")
        return NOT_STARTED
    return FOUND if run.findings.kinds else NOTHING_FOUND


if __name__ == "__main__":
    sys.exit(main())

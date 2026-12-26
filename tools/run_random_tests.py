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
several of one fuzzer. The next round goes to the one that has had the least time so far. Each round has
other inputs: its seed comes from the seed of the run, the name of the fuzzer and the number of the round, so
that a run with the same seed gives the same rounds again. The targets keep the inputs that reach new code in
the corpus folder, FOLDER/corpus without --corpus, from which the next run goes on.

A finding ends its round and not the run. Findings that differ only in their numbers are one kind. The folder
FOLDER/findings/kind-N keeps the first cases of a kind, each with what was expected and observed, the command
that repeats it, the end of the output, the input of a target, and what a second run of the same inputs gave;
later cases are counted. FOLDER/findings/kinds.txt lists the kinds.

--report-seconds  how often a line says how far the run is
--memory-gib      the memory that all rounds may hold together: above it the largest process is ended, which
                  is a finding of its round
--without-targets leaves out the targets of tools/fuzz, which need cargo-fuzz and a nightly toolchain

The exit status is 0 if nothing was found, 1 if something was, and 2 if the run did not start.
"""

from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import random_findings
import run_fuzzers
import run_suite_fuzzers
import run_tests
from random_findings import Case, Findings

NOTHING_FOUND, FOUND, NOT_STARTED = 0, 1, 2
REPORT_SECONDS = 180
MEMORY_GIB = 32
BYTES_OF_A_GIB = 1024**3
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
# The seed of libFuzzer has 32 bits, and 0 asks for one of its own.
LARGEST_TARGET_SEED = 0xFFFF_FFFF
LONGEST_LINE = 240
# Places in /proc/PID/stat after the name of the program: the process group and the pages in memory.
GROUP_FIELD, PAGES_FIELD = 2, 21


class StoppedError(Exception):
    """The run was stopped before or while a process of it ran."""


def say(text: str) -> None:
    line = f"{time.strftime('%H:%M:%S')} {' '.join(text.split())}"
    print(line[:LONGEST_LINE], flush=True)


@dataclass
class Processes:
    """The processes of the rounds. Each has a process group of its own, which Ctrl-C does not reach, so that
    a round that is ended by hand is no finding."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    running: dict[int, subprocess.Popen[bytes]] = field(default_factory=dict)
    above_the_limit: set[int] = field(default_factory=set)
    is_stopped: bool = False

    def run(self, command: Sequence[str], folder: Path, variables: Mapping[str, str], output: Path) -> tuple[int, bool]:
        """Runs a command with its output in a file; gives its exit status, and whether it was ended because the
        run held too much memory."""
        with output.open("wb") as file:
            with self.lock:
                if self.is_stopped:
                    raise StoppedError
                process = subprocess.Popen(
                    command,
                    cwd=folder,
                    env={**os.environ, **variables},
                    stdin=subprocess.DEVNULL,
                    stdout=file,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
                self.running[process.pid] = process
            # The process is waited for but kept as an ended one until its group is ended too: only then can
            # its number be given to another.
            os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT)
            with self.lock:
                end_group(process.pid)
                status = process.wait()
                del self.running[process.pid]
                too_large = process.pid in self.above_the_limit
                self.above_the_limit.discard(process.pid)
                if self.is_stopped and status == -signal.SIGKILL:
                    raise StoppedError
        return status, too_large

    def stop(self) -> None:
        """Ends every process, and starts no other."""
        with self.lock:
            self.is_stopped = True
            for group in self.running:
                end_group(group)

    def keep_below(self, limit: int) -> None:
        """Ends the largest process group if all of them together hold more memory than the limit, in bytes."""
        with self.lock:
            held = memory_of_groups(self.running)
            if sum(held.values()) <= limit:
                return
            largest = max(held, key=lambda group: held[group])
            self.above_the_limit.add(largest)
            end_group(largest)
        say(f"MEMORY: the rounds held {sum(held.values()) / BYTES_OF_A_GIB:.1f} GiB; the largest was ended")


def end_group(group: int) -> None:
    try:
        os.killpg(group, signal.SIGKILL)
    except ProcessLookupError:
        return


def memory_of_groups(groups: Mapping[int, object]) -> dict[int, int]:
    """The bytes in memory that the processes of each group hold."""
    held = dict.fromkeys(groups, 0)
    page = os.sysconf("SC_PAGE_SIZE")
    for process in filter(lambda entry: entry.name.isdigit(), Path("/proc").iterdir()):
        try:
            stat = (process / "stat").read_text(errors="replace")
        except OSError:
            continue
        fields = stat.rpartition(")")[2].split()
        group = int(fields[GROUP_FIELD])
        if group in held:
            held[group] += int(fields[PAGES_FIELD]) * page
    return held


@dataclass
class Work:
    """A fuzzer or a target, and what its rounds have given so far."""

    name: str
    rounds: int = 0
    inputs: int = 0
    seconds: float = 0
    started: dict[int, float] = field(default_factory=dict)

    def time_so_far(self, now: float) -> float:
        return self.seconds + sum(now - start for start in self.started.values())

    def play(self, number: int, run: Run, folder: Path) -> tuple[int, list[Case]]:
        """Plays the round with this number, whose files go to `folder`; gives its inputs and its findings."""
        raise NotImplementedError

    def inputs_so_far(self, folder: Path) -> int:
        """The inputs that a round which is not at its end has given, by its files."""
        raise NotImplementedError


@dataclass
class SuiteFuzzer(Work):
    """A fuzzer of the conformance workspace."""

    suite: str = ""
    program: run_tests.Program | None = None

    def start(self, run: Run, folder: Path, variables: Mapping[str, str]) -> tuple[int, bool, list[dict[str, object]]]:
        """Runs the fuzzer; gives its exit status, whether it was ended for its memory, and its failed checks."""
        results = folder / "results.jsonl"
        results.unlink(missing_ok=True)
        files = {RESULTS_VARIABLE: str(results), PROGRESS_VARIABLE: str(folder / "progress.txt")}
        command = [self.program.path, "--exact", self.name, "--include-ignored", "--test-threads=1"]
        status, too_large = run.processes.run(
            command,
            self.program.folder,
            {INPUT_SECONDS_VARIABLE: SECONDS_FOR_ONE_INPUT, **files, **variables},
            folder / "output.txt",
        )
        return status, too_large, random_findings.failed_checks(results) if status else []

    def play(self, number: int, run: Run, folder: Path) -> tuple[int, list[Case]]:
        variables = run_suite_fuzzers.variables(run_suite_fuzzers.seed_of_round(run.seed, self.name, number))
        status, too_large, checks = self.start(run, folder, variables)
        inputs = self.inputs_so_far(folder)
        if not status:
            return inputs, []
        output = random_findings.end_of(folder / "output.txt")
        if too_large:
            checks = [{"observed": "the round held the most memory when all rounds together passed the limit"}]
        elif not checks:
            checks = [{"observed": f"no failed check: {random_findings.failure_in(output, status)}"}]
        cases = []
        for check in checks:
            asked = random_findings.variables_in(str(check["observed"])) or variables
            cases.append(Case(self.name, check, self.command(asked), output, variables=asked))
        return inputs, cases

    def inputs_so_far(self, folder: Path) -> int:
        return random_findings.inputs_given(folder / "progress.txt")

    def command(self, variables: Mapping[str, str]) -> str:
        settings = " ".join(f"{name}={text}" for name, text in variables.items())
        return f"{settings} python3 tools/run_tests.py --suite {self.suite} --filter {self.name}"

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
            f"-timeout={SECONDS_FOR_ONE_INPUT}",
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
            work = min(self.works, key=lambda each: (each.time_so_far(now), len(each.started)))
            number = work.rounds + len(work.started)
            work.started[number] = now
        folder = self.folder_of(work, number)
        folder.mkdir(parents=True)
        try:
            inputs, cases = work.play(number, self, folder)
        except StoppedError:
            # The round is not at its end, but its inputs were given.
            with self.lock:
                work.inputs += work.inputs_so_far(folder)
            raise
        with self.lock:
            work.seconds += time.monotonic() - work.started.pop(number)
            work.rounds += 1
            work.inputs += inputs
        for case in cases:
            self.keep(work, case, folder)
        random_findings.remove(folder)

    def folder_of(self, work: Work, number: int) -> Path:
        return self.folder / "rounds" / f"{work.name}-{number}"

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
        lines = [f"{'fuzzer':<42}{'rounds':>9}{'inputs':>16}{'processor min':>15}{'findings':>10}"]
        for work in self.works:
            found = self.findings.of_test(work.name)
            minutes = work.time_so_far(now) / SECONDS_OF_A_MINUTE
            lines.append(f"{work.name:<42}{work.rounds:>9}{work.inputs:>16}{minutes:>15.0f}{found:>10}")
        return "\n".join([*lines, *self.findings.listed()])


def suite_works() -> list[Work] | None:
    """The fuzzers of both suites, built; none if those of a suite do not build or there are none."""
    works: list[Work] = []
    for suite in run_tests.SUITES:
        found = run_suite_fuzzers.fuzzers_of(suite)
        if not found:
            print(f"the suite {suite} gave no fuzzer to run")
            return None
        works += [SuiteFuzzer(name=fuzzer.test, suite=suite, program=fuzzer.program) for fuzzer in found]
    return works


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
    return [Target(name=target) for target in run_fuzzers.TARGETS]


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
    print(run.summary(), flush=True)
    if run.broken:
        print(f"the run ended by itself: {run.broken[0]!r}")
        return NOT_STARTED
    return FOUND if run.findings.kinds else NOTHING_FOUND


if __name__ == "__main__":
    sys.exit(main())

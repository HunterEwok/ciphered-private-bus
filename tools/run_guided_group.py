#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Searches among the lives of a group of core devices, guided by what they reach: code of the library, and situations
of the devices.

    CPB_LIBRARY_DIR=DIR python3 tools/run_guided_group.py SECONDS --corpus FOLDER --findings FOLDER
        [--jobs NUMBER] [--suites SUITE,SUITE] [--without-marks | --random-lives] [--known FILE] [--summary FILE]
        [--memory-gib NUMBER] [--report-seconds NUMBER] [--without-a-group]
    CPB_LIBRARY_DIR=DIR python3 tools/run_guided_group.py --merge --corpus FOLDER --findings FOLDER [...]

DIR holds a library that counts what it reaches, as `CPB_LIBRARY_BUILD=instrumented sh tools/build_core_library.sh
COMMIT DIR` makes it. SECONDS is how long the search takes; it does not count the build and the making of the first
groups. libFuzzer plays a life, keeps it if it reached something new, and goes on from the lives it kept
(tools/fuzz-group). Something new is a place in the code of the library, or a mark: how a device stood beside the host,
what it was given there and did, or which records it held (tests/conformance/src/scripts/marks.rs).

  --corpus    the folder that keeps those lives, a folder in it for each cipher suite. The next run goes on from them.
              The steps of a life do not depend on the cipher suite: a process also goes on from the lives kept in the
              others
  --findings  a new or empty folder for the lives that went wrong, by kind, as tools/run_random_tests.py keeps its
              findings: kinds.txt and kinds.json list the kinds, and kind-N/case-M has what was observed, the steps of
              the life as a file of tests/conformance/kept-lives, and the command that plays it again, in which that
              file stands without its folder. The search goes on after a finding
  --jobs      how many processes search side by side; without it, one for each processor this process may use. Each
              is in one cipher suite at a time. A suite in which a life takes long gets a smaller share of the time
              (SHARES); if its share is less than one turn of a process, it has a turn in some runs and none in others
  --suites    the cipher suites to search in, such as 0x0001,0x0006; without it, all that the library supports
  --without-marks  goes on from a life only if it reached new code of the library, to compare what that finds
  --random-lives  plays random lives in place of changed ones, as the test fuzz_written_lives_of_a_group does, to
              compare what they reach in the same time. To be given a corpus of its own
  --known     a file with the names of findings that are known, one on each line, `#` before a comment. They are
              counted and fail nothing, but a run with such a list is never a run without findings
  --merge     searches nothing: it leaves in the corpus only the lives that reach something the others do not, and then
              puts each one of them to the full load as well, which the search leaves out as it takes long. To be run
              from time to time, and after a change of the library
  --summary   a file for the numbers of the run: an object of JSON with the lives played (`runs`), `runs_per_second` of
              all processes together, the lives kept (`corpus`), the places of the library that they reach (`reached`,
              the largest number of one cipher suite), the kinds of `findings`, and the same for each suite in `suites`,
              with the marks met, the steps of a life and the milliseconds that its parts took. `found` has each
              finding, known ones too: its name, its kind, how many lives and processes met it, and after how many
              seconds of the search the first one did. It is not written if no life was played
  --memory-gib      the memory that all processes may hold together: above it the largest one is ended, which is no
                    finding, and starts again
  --report-seconds  how often a line says how far the run is
  --without-a-group for a library that supports no cipher suite, such as the stub: no life is played, and the run
                    shows only that the parts work together

Ctrl-C or SIGTERM ends the search, which then says what it came to. Nothing is shown or kept of what the processes
print, since a message of the library may quote its sources: the command that plays a life again shows it.

The exit status is 0 if nothing was found; 1 if something was; 2 if the search did not start or a process of it broke
off; and 3 if nothing was found but the file of --known names a finding.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from pathlib import Path

import random_findings
from process_groups import BYTES_OF_A_GIB, Processes, StoppedError, say
from random_findings import Case, Findings
from run_fuzzers import REACHED, TRIED
from run_tests import LIBRARY_FOLDER, ONLY_SUITE

ROOT = Path(__file__).resolve().parents[1]
TARGET_FOLDER = ROOT / "tools" / "fuzz-group"
BUILD = ("cargo", "build", "--release", "--locked", "--message-format=json-render-diagnostics")
NOTHING_FOUND, FOUND, BROKEN, ONLY_KNOWN = 0, 1, 2, 3

# The variables of the target (tools/fuzz-group/src/main.rs), and what it writes.
FINDINGS_VARIABLE = "CPB_GUIDED_FINDINGS"
LOG_VARIABLE = "CPB_GUIDED_LOG"
FULL_LOAD_VARIABLE = "CPB_GUIDED_FULL_LOAD"
FIRST_INPUTS_VARIABLE = "CPB_GUIDED_FIRST_INPUTS"
TOLD_LIFE_VARIABLE = "CPB_GUIDED_TOLD_LIFE"
OTHER_LIVES_VARIABLE = "CPB_GUIDED_OTHER_LIVES"
SHARED_LIVES_VARIABLE = "CPB_GUIDED_SHARED_LIVES"
WITHOUT_MARKS_VARIABLE = "CPB_GUIDED_WITHOUT_MARKS"
RANDOM_LIVES_VARIABLE = "CPB_GUIDED_RANDOM_LIVES"
YES = "1"
SUITES_FILE = "suites.txt"
BEGAN, PLAYED, MET, MARKED = "began", "played", "found", "marks"
COMMENT = "# "
TEST = "tools/run_guided_group.py"
# What plays the life of a file.
PLAYS_A_LIFE = "python3 tools/play_life.py"
TOLD_FINDING = re.compile(r"finding (?P<name>\w+): (?P<kind>.*)")
# Its own messages; the others may be of the library.
OWN_MESSAGE = "tools/run_guided_group.py: "

# The share of the time that each cipher suite has, of those searched in. A life takes several times as long in 0x0002
# to 0x0005 as in the other two, and most of the library is the same in all of them.
SHARES = {"0x0001": 35, "0x0006": 35, "0x0003": 10, "0x0004": 10, "0x0002": 5, "0x0005": 5}
SHARE_OF_ANOTHER_SUITE = 5
# The least time that a process stays in a suite, if the search is not shorter: it first makes the groups that lives
# begin with and plays the lives of the corpus.
SECONDS_OF_A_TURN = 300
# The numbers in a line of the log after the word PLAYED: the lives, their steps, and the time that each part took.
COUNTED_LIVES = ("played", "read", "steps")
PARTS_OF_A_LIFE = ("beginning", "steps", "end", "judging")
# In place of a cipher suite, for a library without any.
NO_SUITE = "none"
# libFuzzer's exit status when it is asked to end.
INTERRUPTED = 72
# The bytes of a script of the most steps (LONGEST in tests/conformance/src/scripts/changes.rs).
LONGEST_INPUT = 520
# The target ends a step that takes too long by itself, so this is for a life that never comes to its end.
SECONDS_FOR_ONE_LIFE = 1200
MEMORY_OF_ONE_LIFE_MIB = 4096
# What libFuzzer calls an input at which the program ended.
ENDED_AT = ("crash-", "timeout-", "oom-")
# A process that ended at a life starts again from the corpus, but not without end.
MOST_ENDS = 5
REPORT_SECONDS = 180
MEMORY_GIB = 32
# How often the memory and the findings are looked at.
LOOK_SECONDS = 2
SECONDS_TO_END = 20
SECONDS_OF_A_MINUTE = 60

COUNTERS = re.compile(r"\((?P<places>\d+) inline 8-bit counters\)")
HELD = re.compile(r"^stat::peak_rss_mb:\s+(?P<mebibytes>\d+)$", re.MULTILINE)
PLAYED_FILE = re.compile(r"^Running: (?P<file>.+)$", re.MULTILINE)
REACHED_BY_MERGE = re.compile(r"(?P<places>\d+) new coverage edges")


@dataclass
class Met:
    """How often a finding was met, and when first, in seconds of the system's clock."""

    lives: int
    processes: int
    first: float

    def and_also(self, other: Met) -> Met:
        return Met(self.lives + other.lives, self.processes + other.processes, min(self.first, other.first))


def add_met(found: dict[str, Met], other: Mapping[str, Met]) -> None:
    for name, met in other.items():
        found[name] = found[name].and_also(met) if name in found else met


@dataclass
class Came:
    """What the processes of one cipher suite came to."""

    runs: int = 0
    # What the logs of the processes say, up to their last line: the lives played, those of them that were read from
    # files, the steps of all of them, the milliseconds that each part of all lives took, and the marks met.
    logged: int = 0
    read: int = 0
    steps: int = 0
    parts: Counter[str] = field(default_factory=Counter)
    marks: set[str] = field(default_factory=set)
    seconds: float = 0
    places: int = 0
    places_in_all: int = 0
    # The most memory that one process held.
    memory_mib: int = 0
    found: dict[str, Met] = field(default_factory=dict)

    def add(self, other: Came) -> None:
        self.runs += other.runs
        self.logged += other.logged
        self.read += other.read
        self.steps += other.steps
        self.marks |= other.marks
        self.parts.update(other.parts)
        self.seconds += other.seconds
        self.places = max(self.places, other.places)
        self.places_in_all = max(self.places_in_all, other.places_in_all)
        self.memory_mib = max(self.memory_mib, other.memory_mib)
        add_met(self.found, other.found)


@dataclass(frozen=True)
class Ended:
    """A process of the target that has ended."""

    status: int
    output: str
    came: Came
    # The input at which the program ended, if it did not come to its end.
    at: Path | None
    # It was ended because all processes together held too much memory.
    too_large: bool = False

    @property
    def is_done(self) -> bool:
        return self.at is None and not self.too_large


class BrokenOffError(Exception):
    """A process of the target did not do its work, for a reason that is no finding."""


def turns_of(suites: Sequence[str], jobs: int, seconds: int, offset: float) -> list[list[tuple[str, int]]]:
    """For each job, the cipher suites it searches in, one after the other, and for how many seconds each.

    The time of all jobs is a row of turns, and each suite has its share of the row. A turn goes to the suite in whose
    share it lies at `offset`, a number from 0 to 1 that is another in each run: the number of turns of a suite is then
    its share rounded up or down, and over many runs it is the share."""
    turns_of_a_job = max(1, seconds // SECONDS_OF_A_TURN)
    turns = jobs * turns_of_a_job
    shares = [SHARES.get(suite, SHARE_OF_ANOTHER_SUITE) for suite in suites]
    row = []
    for turn in range(turns):
        place, first = (turn + offset) / turns * sum(shares), 0
        for suite, share in zip(suites, shares, strict=True):
            first += share
            if place < first:
                row.append(suite)
                break
        else:
            # The last sum may be rounded.
            row.append(suites[-1])
    jobs_turns = []
    for job in range(jobs):
        counted = Counter(row[job * turns_of_a_job : (job + 1) * turns_of_a_job])
        jobs_turns.append([(suite, seconds * count // turns_of_a_job) for suite, count in counted.items()])
    return jobs_turns


@dataclass
class Log:
    """What the target writes as it goes."""

    began: float | None = None
    played: int = 0
    read: int = 0
    steps: int = 0
    parts: Counter[str] = field(default_factory=Counter)
    marks: set[str] = field(default_factory=set)
    found: dict[str, Met] = field(default_factory=dict)


def read_log(path: Path) -> Log:
    log = Log()
    for line in path.read_text().splitlines() if path.exists() else ():
        word, _, rest = line.partition(" ")
        if word == BEGAN and log.began is None:
            log.began = float(rest)
        elif word == PLAYED:
            numbers = [int(number) for number in rest.split()]
            # The line may be half written.
            if len(numbers) == len(COUNTED_LIVES + PARTS_OF_A_LIFE):
                log.played, log.read, log.steps, *parts = numbers
                log.parts = Counter(dict(zip(PARTS_OF_A_LIFE, parts, strict=True)))
        elif word == MARKED:
            log.marks.update(rest.split())
        elif word == MET and len(rest.split()) == len(("name", "time")):
            name, when = rest.split()
            before = log.found.get(name)
            log.found[name] = Met(before.lives + 1, 1, before.first) if before else Met(1, 1, float(when))
    return log


def came_of(output: str, log: Log, now: float) -> Came:
    """What a process came to, by what libFuzzer printed and by its log."""
    tried, counters, held = (pattern.search(output) for pattern in (TRIED, COUNTERS, HELD))
    merged = REACHED_BY_MERGE.search(output)
    reached = [int(each["edges"]) for each in REACHED.finditer(output)]
    if merged:
        reached.append(int(merged["places"]))
    return Came(
        runs=int(tried["inputs"]) if tried else log.played,
        logged=log.played,
        read=log.read,
        steps=log.steps,
        parts=log.parts,
        marks=log.marks,
        seconds=now - log.began if log.began else 0,
        places=max(reached, default=0),
        places_in_all=int(counters["places"]) if counters else 0,
        memory_mib=int(held["mebibytes"]) if held else 0,
        found=log.found,
    )


def known_findings(path: Path | None) -> set[str]:
    if path is None:
        return set()
    lines = (line.partition("#")[0].strip() for line in path.read_text(encoding="utf-8").splitlines())
    return {line for line in lines if line}


def case_of(life: Path) -> tuple[str, Case]:
    """The name of the finding that a life shows, and its case. The file begins with comments: the name and the kind,
    then what was observed."""
    text = life.read_text(encoding="utf-8")
    comments = [line.removeprefix(COMMENT) for line in text.splitlines() if line.startswith(COMMENT)]
    told = TOLD_FINDING.fullmatch(comments[0])
    name, kind = told["name"], told["kind"]
    check = {
        # The section and the beginning of what was observed tell kinds apart (Case.kind), and two findings may begin
        # with the same words.
        "section": f"finding {name}",
        "expected": "the life of a group comes to its end as the text says",
        "observed": kind,
        "told": "\n".join(comments[1:]),
    }
    # The library of this command is a released one: only a program with libFuzzer in it loads the other.
    return name, Case(TEST, check, f"{PLAYS_A_LIFE} {life.name}", text, input=life)


@dataclass
class Search:
    """The processes of one run of this script."""

    target: Path
    corpus: Path
    findings: Findings
    known: set[str]
    # A folder of this run, with one for each process in it.
    work: Path
    processes: Processes = field(default_factory=Processes)
    lock: threading.Lock = field(default_factory=threading.Lock)
    came: dict[str, Came] = field(default_factory=dict)
    broken: list[str] = field(default_factory=list)
    started: int = 0
    # The files of lives that went wrong which were already taken.
    taken: set[Path] = field(default_factory=set)
    stopped: threading.Event = field(default_factory=threading.Event)
    has_random_lives: bool = False
    is_without_marks: bool = False
    began: float = field(default_factory=time.time)
    # The kind of each finding, by its name.
    kinds: dict[str, str] = field(default_factory=dict)

    def first_inputs(self) -> list[str]:
        """Writes the lives that every search begins with; gives the cipher suites that the library supports."""
        (self.work / "first").mkdir()
        output = self.work / "first.txt"
        variables = {FIRST_INPUTS_VARIABLE: str(self.work / "first")}
        status, _ = self.processes.run([str(self.target)], self.work, variables, output)
        if status:
            raise BrokenOffError(self.reason(status, output.read_text(errors="replace")))
        return (self.work / SUITES_FILE).read_text().split()

    @staticmethod
    def reason(status: int, output: str) -> str:
        """Why a process broke off, without what the library may have printed."""
        own = [line.removeprefix(OWN_MESSAGE) for line in output.splitlines() if line.startswith(OWN_MESSAGE)]
        return "; ".join(own) or f"a process of the target ended with exit status {status}"

    def corpus_of(self, suite: str) -> Path:
        return self.corpus / suite

    def start(self, suite: str, arguments: Sequence[str], variables: dict[str, str], folder: Path) -> Ended:
        """Runs one process of the target in `folder` and reads what came of it."""
        with self.lock:
            self.started += 1
            own = self.work / f"{suite}-{self.started}"
        lives = own / "lives"
        lives.mkdir(parents=True)
        output, log = own / "output.txt", own / "log.txt"
        options = [
            f"-artifact_prefix={own}{os.sep}",
            f"-max_len={LONGEST_INPUT}",
            f"-timeout={SECONDS_FOR_ONE_LIFE}",
            f"-report_slow_units={SECONDS_FOR_ONE_LIFE}",
            f"-rss_limit_mb={MEMORY_OF_ONE_LIFE_MIB}",
            "-print_final_stats=1",
            "-print_funcs=0",
            "-print_pcs=0",
        ]
        settings = {FINDINGS_VARIABLE: str(lives), LOG_VARIABLE: str(log), **variables}
        if suite != NO_SUITE:
            settings[ONLY_SUITE] = suite
        status, too_large = self.processes.run([str(self.target), *options, *arguments], folder, settings, output)
        said = output.read_text(errors="replace")
        came = came_of(said, read_log(log), time.time())
        at = next((path for path in sorted(own.iterdir()) if path.name.startswith(ENDED_AT)), None)
        if too_large:
            return Ended(status, said, came, None, too_large=True)
        if status not in {0, INTERRUPTED} and at is None and self.stopped.is_set():
            raise StoppedError
        if status not in {0, INTERRUPTED} and at is None:
            raise BrokenOffError(self.reason(status, said))
        if not came.places_in_all:
            raise BrokenOffError(
                "the library does not count what it reaches: build it with CPB_LIBRARY_BUILD=instrumented"
            )
        return Ended(status, said, came, at)

    def keep(self, suite: str, ended: Ended, variables: dict[str, str]) -> None:
        """Adds what a process came to, and writes down the life at which the program ended, if one did."""
        if ended.at:
            add_met(ended.came.found, {self.write_down(suite, ended.at, variables): Met(1, 1, time.time())})
        with self.lock:
            self.came.setdefault(suite, Came()).add(ended.came)
        self.take_findings()

    def write_down(self, suite: str, at: Path, variables: dict[str, str]) -> str:
        """Writes the life of the input `at` beside those that went wrong; gives the name of the finding."""
        how, _, _ = at.name.partition("-")
        name = f"program_ended_by_{how}"
        told = at.with_name("told.txt")
        settings = {**variables, TOLD_LIFE_VARIABLE: str(told)}
        try:
            self.start(suite, [str(at)], settings, self.work)
        except BrokenOffError as error:
            say(f"the life at which the program ended was not played again: {error}")
        text = told.read_text(encoding="utf-8") if told.exists() else f"{COMMENT}this life was not played again\n"
        kind = f"the program ended in a life: {how}; the first line below says what came of it when it was played again"
        (at.parent / "lives" / f"{name}.txt").write_text(f"{COMMENT}finding {name}: {kind}\n{text}", encoding="utf-8")
        return name

    def take_findings(self) -> None:
        """Adds the lives that went wrong to the findings, but for known ones."""
        with self.lock:
            new = sorted(set(self.work.glob("*/lives/*.txt")) - self.taken)
            self.taken.update(new)
        for life in new:
            name, case = case_of(life)
            self.kinds[name] = case.check["observed"]
            if name in self.known:
                continue
            kind, place = self.findings.add(case)
            if place and place.name == random_findings.FIRST_CASE:
                say(f"FINDING, kind {kind.number}: {name}: {case.check['observed']}")

    def variables_of(self, suite: str) -> dict[str, str]:
        """What a search in the suite is told of the lives to try."""
        if self.has_random_lives:
            return {RANDOM_LIVES_VARIABLE: YES}
        own = self.corpus_of(suite)
        others = [str(folder) for folder in sorted(self.corpus.iterdir()) if folder != own]
        return {OTHER_LIVES_VARIABLE: os.pathsep.join(others), SHARED_LIVES_VARIABLE: str(own), **self.guided_by()}

    def guided_by(self) -> dict[str, str]:
        return {WITHOUT_MARKS_VARIABLE: YES} if self.is_without_marks else {}

    def search(self, turns: Sequence[tuple[str, int]]) -> None:
        """The work of one job."""
        for suite, seconds in turns:
            end = time.monotonic() + seconds
            folders = [str(self.corpus_of(suite))]
            if not self.has_random_lives:
                folders.append(str(self.work / "first"))
            for _ in range(MOST_ENDS):
                # Without a limit, 0 for libFuzzer, it would never end.
                left = max(1, round(end - time.monotonic()))
                # Without -reload=0 a process would play every life that another one keeps.
                options = [f"-max_total_time={left}", "-reload=0"]
                ended = self.start(suite, [*options, *folders], self.variables_of(suite), self.work)
                self.keep(suite, ended, {})
                if ended.is_done or time.monotonic() >= end:
                    break

    def shrink(self, suite: str) -> None:
        """Leaves in the corpus of a suite only the lives that reach something the others do not."""
        kept = self.corpus_of(suite)
        smaller, before = self.corpus / f".{suite}-smaller", self.corpus / f".{suite}-before"
        for folder in (smaller, before):
            shutil.rmtree(folder, ignore_errors=True)
        smaller.mkdir()
        ended = self.start(suite, ["-merge=1", str(smaller), str(kept)], self.guided_by(), self.work)
        self.keep(suite, ended, {})
        if ended.status or ended.too_large:
            say(f"{suite}: the corpus stays as it is, since the work on it was not finished")
            shutil.rmtree(smaller)
            return
        count = len(list(kept.iterdir()))
        kept.rename(before)
        smaller.rename(kept)
        shutil.rmtree(before)
        say(f"{suite}: {len(list(kept.iterdir()))} lives stay of {count}")

    def put_to_the_full_load(self, suite: str, lives: Sequence[str]) -> None:
        """Plays the lives, which are names of files in the corpus of the suite, with the full load at their ends."""
        variables = {FULL_LOAD_VARIABLE: YES}
        while lives:
            ended = self.start(suite, lives, variables, self.corpus_of(suite))
            # One at least, so that this comes to an end.
            played = max(1, len(PLAYED_FILE.findall(ended.output)))
            ended.came.runs = played
            self.keep(suite, ended, variables)
            if ended.is_done:
                return
            lives = lives[played:]

    def go(self, tasks: Sequence[Callable[[], None]], arguments: argparse.Namespace) -> None:
        """Does the tasks, so many side by side as there are jobs, and says from time to time how far they are."""
        memory = int(arguments.memory_gib * BYTES_OF_A_GIB)
        begun = said = time.monotonic()
        with ThreadPoolExecutor(max_workers=arguments.jobs) as pool:
            running = {pool.submit(self.guarded, task) for task in tasks}
            while running and not self.stopped.is_set():
                running = wait(running, timeout=LOOK_SECONDS).not_done
                self.processes.keep_below(memory)
                self.take_findings()
                now = time.monotonic()
                if running and now - said >= arguments.report_seconds:
                    said = now
                    say(self.alive(now - begun))
            if running:
                say("ending the search")
                self.processes.ask_to_end()
                wait(running, timeout=SECONDS_TO_END)
                self.processes.stop()
        self.take_findings()

    def guarded(self, task: Callable[[], None]) -> None:
        try:
            task()
        except StoppedError:
            return
        except (BrokenOffError, OSError) as error:
            with self.lock:
                self.broken.append(str(error))

    def alive(self, seconds: float) -> str:
        runs = sum(read_log(log).played for log in self.work.glob("*/log.txt"))
        kept = sum(len(list(folder.iterdir())) for folder in self.corpus.iterdir() if folder.is_dir())
        minutes = seconds / SECONDS_OF_A_MINUTE
        return f"alive {minutes:.0f} min: {runs} runs done, {kept} lives kept, {self.findings.count()}"


def numbers_of(search: Search, suite: str) -> dict[str, object]:
    came = search.came[suite]
    known = len(search.known.intersection(came.found))
    return {
        "runs": came.runs,
        "runs_per_second_of_a_process": round(came.runs / came.seconds, 2) if came.seconds > 0 else 0,
        "read_again": came.read,
        "steps_of_a_life": round(came.steps / max(1, came.logged), 1),
        "marks": len(came.marks),
        "milliseconds_of_a_life": {part: round(came.parts[part] / max(1, came.logged)) for part in PARTS_OF_A_LIFE},
        "process_seconds": round(came.seconds),
        "corpus": len(list(search.corpus_of(suite).iterdir())),
        "reached": came.places,
        "places": came.places_in_all,
        "memory_mib_of_a_process": came.memory_mib,
        "findings": len(came.found) - known,
        "known": known,
    }


def findings_of(search: Search) -> list[dict[str, object]]:
    """Each finding, known ones too, the first one met first."""
    found: dict[str, Met] = {}
    for came in search.came.values():
        add_met(found, came.found)
    return [
        {
            "name": name,
            "kind": search.kinds.get(name, ""),
            "known": name in search.known,
            "lives": met.lives,
            "processes": met.processes,
            "first_after_seconds": round(max(0, met.first - search.began)),
        }
        for name, met in sorted(found.items(), key=lambda each: each[1].first)
    ]


def lines_of_findings(found: Sequence[Mapping[str, object]]) -> str:
    """A line for each finding, with its whole kind: one fault of a library may have several names."""
    return "\n".join(
        f"finding {each['name']}{' (known)' if each['known'] else ''}: first after {each['first_after_seconds']} s,"
        f" {each['lives']} lives in {each['processes']} processes: {each['kind']}"
        for each in found
    )


def summary(search: Search, seconds: float) -> dict[str, object]:
    """The numbers of a run that took so many seconds."""
    suites = {suite: numbers_of(search, suite) for suite in sorted(search.came)}
    runs = sum(numbers["runs"] for numbers in suites.values())
    return {
        "runs": runs,
        "runs_per_second": round(runs / max(1, seconds)),
        "corpus": sum(numbers["corpus"] for numbers in suites.values()),
        "reached": max(numbers["reached"] for numbers in suites.values()),
        "findings": len(search.findings.kinds),
        "found": findings_of(search),
        "suites": suites,
    }


def table(suites: Mapping[str, Mapping[str, object]]) -> str:
    """The numbers of each cipher suite, a line for each."""
    lines = []
    for suite, numbers in suites.items():
        speed = f"{numbers['runs']} lives played, {numbers['runs_per_second_of_a_process']} in a second of a process"
        kept = f"{numbers['corpus']} kept, which reach {numbers['reached']} of {numbers['places']} places"
        held = f"at most {numbers['memory_mib_of_a_process']} MiB in a process"
        parts = ", ".join(f"{part} {taken}" for part, taken in numbers["milliseconds_of_a_life"].items())
        steps = f"{numbers['steps_of_a_life']} steps in a life, {numbers['marks']} marks met"
        time_of_it = f"{numbers['read_again']} of the lives read from files; {steps}; ms of a life: {parts}"
        lines.append(
            f"{suite}: {speed}; {time_of_it}; {kept}; {held}; findings {numbers['findings']}, known {numbers['known']}"
        )
    return "\n".join(lines)


def status_of(search: Search) -> int:
    if search.findings.kinds:
        return FOUND
    if search.broken or not search.came:
        return BROKEN
    return ONLY_KNOWN if search.known else NOTHING_FOUND


def build_target() -> Path | None:
    """Builds the target; none if it does not build, with what Cargo said already printed."""
    built = subprocess.run(BUILD, cwd=TARGET_FOLDER, stdout=subprocess.PIPE, text=True, check=False)
    if built.returncode:
        return None
    messages = (json.loads(line) for line in built.stdout.splitlines() if line.startswith("{"))
    programs = [message["executable"] for message in messages if message.get("executable")]
    return Path(programs[-1])


def read_arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="run_guided_group.py")
    parser.add_argument("seconds", type=int, nargs="?")
    parser.add_argument("--corpus", type=Path, required=True)
    parser.add_argument("--findings", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=len(os.sched_getaffinity(0)))
    parser.add_argument("--suites", type=lambda text: text.split(","))
    guided_by = parser.add_mutually_exclusive_group()
    guided_by.add_argument("--without-marks", action="store_true")
    guided_by.add_argument("--random-lives", action="store_true")
    parser.add_argument("--known", type=Path)
    parser.add_argument("--merge", action="store_true")
    parser.add_argument("--summary", type=Path)
    parser.add_argument("--memory-gib", type=float, default=MEMORY_GIB)
    parser.add_argument("--report-seconds", type=float, default=REPORT_SECONDS)
    parser.add_argument("--without-a-group", action="store_true")
    arguments = parser.parse_args(argv)
    if arguments.merge == (arguments.seconds is not None):
        parser.error("give either SECONDS or --merge")
    if arguments.jobs < 1 or (arguments.seconds is not None and arguments.seconds < 1):
        parser.error("SECONDS and --jobs take numbers of at least 1")
    if not os.environ.get(LIBRARY_FOLDER):
        parser.error(f"{LIBRARY_FOLDER} names no library")
    if arguments.findings.exists() and any(arguments.findings.iterdir()):
        parser.error(f"{arguments.findings} is not empty")
    # The programs keep the path of the library.
    os.environ[LIBRARY_FOLDER] = str(Path(os.environ[LIBRARY_FOLDER]).resolve())
    return arguments


def suites_to_search(supported: list[str], asked: list[str] | None, without_a_group: bool) -> list[str]:
    """The cipher suites of the run."""
    if without_a_group:
        if supported:
            raise BrokenOffError("--without-a-group is for a library that supports no cipher suite")
        return [NO_SUITE]
    if not supported:
        raise BrokenOffError("the library supports no cipher suite, so no life would be played")
    missing = set(asked or []).difference(supported)
    if missing:
        raise BrokenOffError(f"the library does not support {', '.join(sorted(missing))}")
    return asked or supported


def run(search: Search, arguments: argparse.Namespace) -> None:
    suites = suites_to_search(search.first_inputs(), arguments.suites, arguments.without_a_group)
    for suite in suites:
        search.corpus_of(suite).mkdir(parents=True, exist_ok=True)
    jobs = arguments.jobs
    if not arguments.merge:
        plan = turns_of(suites, jobs, arguments.seconds, secrets.SystemRandom().random())
        processes = Counter(suite for turns in plan for suite, _ in turns)
        told = ", ".join(f"{count} in {suite}" for suite, count in processes.items())
        say(f"searching for {arguments.seconds} s with {jobs} processes at once: {told}")
        tasks = [lambda turns=turns: search.search(turns) for turns in plan]
        search.began = time.time()
        search.go(tasks, arguments)
        return
    filled = [suite for suite in suites if any(search.corpus_of(suite).iterdir())]
    if not filled:
        raise BrokenOffError("the corpus holds no life")
    say(f"leaving in the corpus only the lives that reach something the others do not: {', '.join(filled)}")
    search.go([lambda suite=suite: search.shrink(suite) for suite in filled], arguments)
    if search.stopped.is_set():
        return
    parts = []
    for suite in filled:
        lives = sorted(path.name for path in search.corpus_of(suite).iterdir())
        parts += [(suite, part) for part in (lives[job::jobs] for job in range(jobs)) if part]
    say("putting the lives that stay to the full load")
    search.go([lambda part=part: search.put_to_the_full_load(*part) for part in parts], arguments)


def main(argv: list[str] | None = None) -> int:
    arguments = read_arguments(argv)
    known = known_findings(arguments.known)
    target = build_target()
    if target is None:
        print("the target of tools/fuzz-group does not build")
        return BROKEN
    corpus, findings = arguments.corpus.resolve(), arguments.findings.resolve()
    for folder in (corpus, findings):
        folder.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="guided-group-") as work:
        search = Search(target, corpus, Findings(findings), known, Path(work))
        search.has_random_lives, search.is_without_marks = arguments.random_lives, arguments.without_marks
        for number in (signal.SIGINT, signal.SIGTERM):
            signal.signal(number, lambda *_: search.stopped.set())
        begun = time.monotonic()
        try:
            run(search, arguments)
        except BrokenOffError as error:
            search.broken.append(str(error))
        for reason in dict.fromkeys(search.broken):
            print(f"BROKEN OFF: {reason}")
        if search.came:
            numbers = summary(search, time.monotonic() - begun)
            print(table(numbers["suites"]))
            if arguments.summary:
                arguments.summary.write_text(json.dumps(numbers, indent=1) + "\n", encoding="utf-8")
        print(lines_of_findings(findings_of(search)) or "no findings", flush=True)
        return status_of(search)


if __name__ == "__main__":
    sys.exit(main())

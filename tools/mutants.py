# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""The mutants of tools/run_suite_mutants.py: what cargo-mutants lists, how one is put into a file, and what is
kept of those tried."""

from __future__ import annotations

import hashlib
import json
import re
import threading
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path

from reached_lines import ReachedLines

# What became of a mutant.
CAUGHT = "caught"
MISSED = "missed"
NOT_REACHED = "not reached"
SAME_LIBRARY = "the same library"
NOT_BUILT = "not built"
OUTCOMES = (CAUGHT, MISSED, NOT_REACHED, SAME_LIBRARY, NOT_BUILT)
# These depend on the tests as well as on the mutant, so other tests may change them.
OPEN_OUTCOMES = {MISSED, NOT_REACHED}

HUNK = re.compile(r"^@@ -(?P<line>\d+)(?:,\d+)? \+\d+(?:,\d+)? @@.*$", re.MULTILINE)
REMOVED, ADDED, NO_NEWLINE = "-", "+", "\\"


class PatchError(ValueError):
    """The change of a mutant is not of the file it is to be put into."""


@dataclass(frozen=True)
class Mutant:
    """One small change of the library on purpose: its file, the change as a patch, and the lines it is in."""

    name: str
    file: str
    patch: str
    first_line: int
    last_line: int
    # The hash of the file before the change: in another version of the file the mutant is another one.
    version: str

    @property
    def key(self) -> str:
        return f"{self.version} {self.name}"


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def listed(text: str, source: Path) -> list[Mutant]:
    """The mutants in what `cargo mutants --list --json --diff` printed for the sources in a folder."""
    versions: dict[str, str] = {}
    found = []
    for entry in json.loads(text):
        file = entry["file"]
        if file not in versions:
            versions[file] = digest((source / file).read_text())
        lines = (entry["span"]["start"]["line"], entry["span"]["end"]["line"])
        found.append(Mutant(entry["name"], file, entry["diff"], *lines, versions[file]))
    return found


def patched(text: str, patch: str) -> str:
    """The text of a file with a change in the unified format."""
    lines, result, at = text.splitlines(keepends=True), [], 0
    hunks = list(HUNK.finditer(patch))
    if not hunks:
        raise PatchError("no change")
    for hunk, following in zip(hunks, [*hunks[1:], None], strict=True):
        start = int(hunk["line"]) - 1
        result += lines[at:start]
        at = start
        body = patch[hunk.end() + 1 : following.start() if following else None]
        for line in body.splitlines(keepends=True):
            if line[0] == ADDED:
                result.append(line[1:])
                continue
            if line[0] == NO_NEWLINE:
                continue
            if at >= len(lines) or lines[at].rstrip("\n") != line[1:].rstrip("\n"):
                message = f"line {at + 1} is not the one of the change"
                raise PatchError(message)
            if line[0] != REMOVED:
                result.append(lines[at])
            at += 1
    return "".join(result + lines[at:])


def is_reached(mutant: Mutant, lines: ReachedLines) -> bool:
    """Whether a line of the mutant is ever run. Where the report tells nothing, a mutant is to be tried."""
    counts = lines.of_file(mutant.file)
    own = [count for line, count in counts.items() if mutant.first_line <= line <= mutant.last_line]
    return not own or any(own)


@dataclass(frozen=True)
class Trial:
    """What came of one mutant: the outcome, the test that failed if one did, and the tests it was tried with."""

    key: str
    name: str
    file: str
    outcome: str
    test: str
    suite: str
    # Which trial of all it was, so that the oldest are repeated first.
    number: int


@dataclass
class Trials:
    """The last trial of each mutant, kept in a file from run to run."""

    path: Path
    of_mutants: dict[str, Trial] = field(default_factory=dict)
    number: int = 0

    def __post_init__(self) -> None:
        if not self.path.exists():
            return
        for line in self.path.read_text().splitlines():
            # A run that was ended may have left half a line.
            if line.endswith("}"):
                trial = Trial(**json.loads(line))
                self.of_mutants[trial.key] = trial
                self.number = max(self.number, trial.number)

    def add(self, mutant: Mutant, outcome: str, test: str, suite: str) -> None:
        self.number += 1
        trial = Trial(mutant.key, mutant.name, mutant.file, outcome, test, suite, self.number)
        self.of_mutants[trial.key] = trial
        with self.path.open("a") as file:
            file.write(json.dumps(asdict(trial)) + "\n")

    def keep_only(self, mutants: Iterable[Mutant]) -> None:
        """Forgets the mutants that are no more."""
        self.of_mutants = {each.key: self.of_mutants[each.key] for each in mutants if each.key in self.of_mutants}
        lines = [json.dumps(asdict(trial)) for trial in self.of_mutants.values()]
        written = self.path.with_suffix(".new")
        written.write_text("".join(f"{line}\n" for line in lines))
        written.replace(self.path)

    def in_order(self, mutants: Iterable[Mutant], suite: str) -> list[Mutant]:
        """What there is to try with these tests: the mutants never tried, those that other tests did not catch,
        then those that other tests caught; the ones tried longest ago first."""

        def place(mutant: Mutant) -> tuple[int, int, str]:
            trial = self.of_mutants.get(mutant.key)
            if trial is None:
                # In the order of their hashes neighbours stand far apart, so a run that is stopped has seen every file.
                return 0, 0, digest(mutant.key)
            return 1 if trial.outcome in OPEN_OUTCOMES else 2, trial.number, ""

        tried = {key for key, trial in self.of_mutants.items() if trial.suite == suite}
        return sorted((mutant for mutant in mutants if mutant.key not in tried), key=place)

    def with_outcome(self, outcome: str) -> list[Trial]:
        return sorted(
            (each for each in self.of_mutants.values() if each.outcome == outcome), key=lambda each: each.name
        )

    def killers(self, file: str) -> list[str]:
        """The tests that caught mutants of a file, the one that did last first."""
        caught = [trial for trial in self.of_mutants.values() if trial.file == file and trial.outcome == CAUGHT]
        ordered = sorted(caught, key=lambda trial: trial.number, reverse=True)
        return list(dict.fromkeys(trial.test for trial in ordered if trial.test))


@dataclass
class KnownTimes:
    """How many seconds each test took that passes on the library as it is, kept in a file from run to run as long as
    the version, which stands for the library and the tests, is the same. The times of the version before only say which
    tests are likely to be long."""

    path: Path
    version: str
    seconds: dict[str, float] = field(default_factory=dict)
    earlier: dict[str, float] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        lines = self.path.read_text().splitlines() if self.path.exists() else []
        # A run that was ended may have left half a line, which is not written again.
        whole = [line for line in lines[1:] if line.endswith("]")]
        self.earlier = dict(json.loads(line) for line in whole)
        if lines[:1] == [json.dumps(self.version)]:
            self.seconds = dict(self.earlier)
        else:
            whole = []
        written = self.path.with_suffix(".new")
        written.write_text("".join(f"{line}\n" for line in (json.dumps(self.version), *whole)))
        written.replace(self.path)

    def add(self, test: str, seconds: float) -> None:
        with self.lock, self.path.open("a") as file:
            self.seconds[test] = seconds
            file.write(json.dumps([test, seconds]) + "\n")

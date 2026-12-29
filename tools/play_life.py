#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Plays lives of a group of core devices that are written down, such as one that went wrong.

    CPB_LIBRARY_DIR=DIR python3 tools/play_life.py FILE... [--shorten NEW_FILE]

DIR holds an ordinary library, as tools/build_core_library.sh makes it without CPB_LIBRARY_BUILD. FILE is a life in the
form of tests/conformance/kept-lives: the finding of each test of tests/conformance/tests/kept_lives.rs ends with one.
The test kept_lives_of_a_group plays it. Shown are what the test prints (the account of the run, if the life goes
wrong, and what the library printed), and what the life came to: each store fault that met a request, request of the
store, refused message, returned status and event, in the words that a line `reaches` of a life takes, with how often it
came. A life that has such lines, and ends well without coming to what they say, missed its situation.

  --shorten  takes steps out of the one life given and writes what is left to NEW_FILE, as long as the life goes wrong
             in the same way or, if it does not go wrong, comes to its end. A life with lines `reaches` keeps the
             steps it needs to come to what they say. Ctrl-C ends this early, with the shortest life so far

The exit status is 0 if every life comes to its end as the text says and to what it is kept for. Otherwise the first of
these that is true of one of them says it: 1 if a life goes wrong, also if the library ends the program in it; 2 if a
life was not played: there is no such file, it holds no life, or there is no library or no test program to play it; and
3 if a life missed its situation.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from run_tests import ALL_PASSED, CORE_SUITE, LIBRARY_FOLDER, Program, build, run, supported_cipher_suites

ENDS_WELL, GOES_WRONG, NOT_PLAYED, MISSED = 0, 1, 2, 3
TEST_FILE = "kept_lives.rs"
PLAYS = "kept_lives_of_a_group"
READS = "kept_lives_are_scripts"
KEPT_LIVES = "CPB_KEPT_LIVES"
# The file to which the test writes the kind of the finding, what the life came to and what it missed.
NOTES = "CPB_FUZZ_PROGRESS"
FINDING, REACHED, MISSES = "finding ", "reached ", "missed "
COMMENT = "#"
# Before a situation that the life has to come to.
REACHES = "reaches"
# The lines of a life that are no steps.
HEADER = frozenset({"suite", "beginning", "network", "end", "seed", REACHES})


class NotPlayedError(Exception):
    """The life was not played, for a reason that says nothing of the library."""


@dataclass(frozen=True)
class Outcome:
    """What came of a life: how it went wrong and what it missed, if it did, what it came to, and what the test
    printed."""

    wrong: str | None
    missed: str | None
    reached: tuple[str, ...]
    output: str

    @property
    def status(self) -> int:
        if self.wrong is not None:
            return GOES_WRONG
        return ENDS_WELL if self.missed is None else MISSED

    def is_like(self, other: Outcome) -> bool:
        # What a life missed names steps by their numbers, which a shorter life changes.
        return self.wrong == other.wrong and (self.missed is None) == (other.missed is None)

    def __str__(self) -> str:
        if self.wrong is not None:
            return f"THE LIFE GOES WRONG: {self.wrong}"
        if self.missed is not None:
            return f"THE LIFE MISSED ITS SITUATION: {self.missed}"
        return "the life comes to its end as the text says"


def outcome_of(status: int, notes: str, output: str) -> Outcome:
    def told(word: str) -> tuple[str, ...]:
        return tuple(line.removeprefix(word) for line in notes.splitlines() if line.startswith(word))

    kinds, missed = told(FINDING), next(iter(told(MISSES)), None)
    if status == ALL_PASSED or (missed is not None and not kinds):
        return Outcome(None, missed, told(REACHED), output)
    # Without a line of the kind the program ended before the life did, or the life could not begin.
    end = f"signal {-status}" if status < 0 else f"status {status}"
    wrong = kinds[0] if kinds else f"the test program ended with {end}"
    return Outcome(wrong, missed, told(REACHED), output)


@dataclass
class Player:
    """Plays lives with one test program."""

    program: Program
    folder: Path

    def life_in(self, file: Path) -> str:
        """The life that `file` holds."""
        if not file.is_file():
            raise NotPlayedError(f"there is no file {file}")
        status, output = run(self.program, READS, {KEPT_LIVES: str(file)})
        if status != ALL_PASSED:
            raise NotPlayedError(f"the file holds no life, or the test program does not start\n{output}")
        return file.read_text(encoding="utf-8")

    def play(self, life: str) -> Outcome:
        path, notes = self.folder / "life.txt", self.folder / "notes.txt"
        path.write_text(life, encoding="utf-8")
        notes.unlink(missing_ok=True)
        status, output = run(self.program, PLAYS, {KEPT_LIVES: str(path), NOTES: str(notes)})
        return outcome_of(status, notes.read_text(encoding="utf-8") if notes.exists() else "", output)


def player_in(folder: Path) -> Player:
    """What plays lives, with its files in `folder`, once it is certain that it can."""
    try:
        suites = supported_cipher_suites(os.environ.get(LIBRARY_FOLDER))
    except OSError as error:
        raise NotPlayedError(f"the library in {LIBRARY_FOLDER} cannot be loaded: {error}") from error
    if not suites:
        raise NotPlayedError(f"{LIBRARY_FOLDER} names no library that supports a cipher suite")
    # The test program keeps the path of the library, and runs in another folder.
    os.environ[LIBRARY_FOLDER] = str(Path(os.environ[LIBRARY_FOLDER]).resolve())
    programs = build(CORE_SUITE)
    program = next((each for each in programs or () if Path(each.name).name == TEST_FILE), None)
    if program is None:
        raise NotPlayedError("the test program does not build")
    return Player(program, folder)


def lines_of(life: str) -> tuple[list[str], list[str]]:
    """The lines of the header of a life and those of its steps, without comments."""
    lines = [line for line in (line.partition(COMMENT)[0].strip() for line in life.splitlines()) if line]
    header = [line for line in lines if line.split()[0] in HEADER]
    return header, [line for line in lines if line.split()[0] not in HEADER]


def shortest(steps: list[str], still_does: Callable[[list[str]], bool]) -> list[str]:
    """Takes out of `steps` as many as it can while `still_does` holds: first halves, then smaller parts, and single
    ones until no one of them can go."""
    size = max(1, len(steps) // 2)
    while steps:
        before = len(steps)
        # From the end, since what comes after a finding is often not needed.
        for first in range((len(steps) - 1) // size * size, -1, -size):
            left = steps[:first] + steps[first + size :]
            if still_does(left):
                steps = left
        if size == 1 and len(steps) == before:
            break
        size = max(1, size // 2)
    return steps


def shorten(player: Player, life: str, outcome: Outcome, new: Path) -> None:
    """Writes to `new` the life with the steps it needs for the same outcome."""
    header, steps = lines_of(life)
    asked = len(steps)
    new.write_text("\n".join([*header, *steps, ""]), encoding="utf-8")

    def still_does(left: list[str]) -> bool:
        # A life has a step at least.
        if not left:
            return False
        shorter = "\n".join([*header, *left, ""])
        if not player.play(shorter).is_like(outcome):
            return False
        new.write_text(shorter, encoding="utf-8")
        print(f"its outcome is the same; steps left: {len(left)}", flush=True)
        return True

    try:
        steps = shortest(steps, still_does)
    except KeyboardInterrupt:
        steps = lines_of(new.read_text(encoding="utf-8"))[1]
        print("stopped: a shorter life may do")
    print(f"{new}: steps left: {len(steps)} of {asked}")


def play_file(player: Player, file: Path, new: Path | None) -> int:
    """Plays the life in `file`, shows what came of it, and writes a shorter one to `new` if asked."""
    print(f"== {file}")
    try:
        life = player.life_in(file.resolve())
    except (NotPlayedError, UnicodeDecodeError) as error:
        print(f"NOT PLAYED: {error}")
        return NOT_PLAYED
    outcome = player.play(life)
    print(outcome.output)
    print("the life came to:", *(outcome.reached or ["nothing that is told"]), sep="\n  ")
    print(outcome, flush=True)
    if new and outcome.status != ENDS_WELL and outcome.wrong is None:
        print(f"{new} is not written: there is nothing to keep of a life that missed its situation")
    elif new and outcome.wrong is None and not any(line.split()[0] == REACHES for line in lines_of(life)[0]):
        print(f"{new} is not written: a life that ends well needs a line `{REACHES}`, or no step of it is needed")
    elif new:
        shorten(player, life, outcome, new)
    return outcome.status


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="play_life.py", description=__doc__.splitlines()[0])
    parser.add_argument("files", type=Path, nargs="+", metavar="FILE")
    parser.add_argument("--shorten", type=Path, metavar="NEW_FILE")
    arguments = parser.parse_args(argv)
    if arguments.shorten and len(arguments.files) > 1:
        parser.error("--shorten takes one FILE")
    with tempfile.TemporaryDirectory(prefix="play-life-") as folder:
        try:
            player = player_in(Path(folder))
        except NotPlayedError as error:
            print(f"NOT PLAYED: {error}")
            return NOT_PLAYED
        ended = [play_file(player, file, arguments.shorten) for file in arguments.files]
    return next((status for status in (GOES_WRONG, NOT_PLAYED, MISSED) if status in ended), ENDS_WELL)


if __name__ == "__main__":
    sys.exit(main())

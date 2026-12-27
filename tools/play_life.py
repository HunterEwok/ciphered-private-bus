#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Plays one life of a group of core devices that is written down, such as one that went wrong.

    CPB_LIBRARY_DIR=DIR python3 tools/play_life.py FILE [--shorten NEW_FILE]

DIR holds an ordinary library, as tools/build_core_library.sh makes it without CPB_LIBRARY_BUILD. FILE is a life in the
form of tests/conformance/kept-lives: the finding of each test of tests/conformance/tests/kept_lives.rs ends with one.
The test kept_lives_of_a_group plays it, and what the test prints is shown: the account of the run, if the life goes
wrong, and what the library printed.

  --shorten  takes steps out of the life as long as it goes wrong in the same way, and writes what is left to NEW_FILE:
             a life for tests/conformance/kept-lives, where every run of the suite plays it. Ctrl-C ends this early,
             with the shortest life so far

The exit status is 0 if the life comes to its end as the text says; 1 if it goes wrong, also if the library ends the
program in it; and 2 if it was not played: there is no such file, it holds no life, or there is no library or no test
program to play it.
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

ENDS_WELL, GOES_WRONG, NOT_PLAYED = 0, 1, 2
TEST_FILE = "kept_lives.rs"
PLAYS = "kept_lives_of_a_group"
READS = "kept_lives_are_scripts"
KEPT_LIVES = "CPB_KEPT_LIVES"
# The file to which the test writes the kind of the finding.
NOTES = "CPB_FUZZ_PROGRESS"
FINDING = "finding "
COMMENT = "#"
# The lines of a life that are no steps.
HEADER = frozenset({"suite", "beginning", "network", "end", "seed"})


class NotPlayedError(Exception):
    """The life was not played, for a reason that says nothing of the library."""


@dataclass(frozen=True)
class Outcome:
    """What came of a life: how it went wrong, if it did, and what the test printed."""

    wrong: str | None
    output: str


def outcome_of(status: int, notes: str, output: str) -> Outcome:
    if status == ALL_PASSED:
        return Outcome(None, output)
    kinds = [line.removeprefix(FINDING) for line in notes.splitlines() if line.startswith(FINDING)]
    # Without a line of the kind the program ended before the life did, or the life could not begin.
    end = f"signal {-status}" if status < 0 else f"status {status}"
    return Outcome(kinds[0] if kinds else f"the test program ended with {end}", output)


@dataclass
class Player:
    """Plays lives with one test program."""

    program: Program
    folder: Path

    def play(self, life: str) -> Outcome:
        path, notes = self.folder / "life.txt", self.folder / "notes.txt"
        path.write_text(life, encoding="utf-8")
        notes.unlink(missing_ok=True)
        status, output = run(self.program, PLAYS, {KEPT_LIVES: str(path), NOTES: str(notes)})
        return outcome_of(status, notes.read_text(encoding="utf-8") if notes.exists() else "", output)


def player_of(file: Path, folder: Path) -> Player:
    """What plays the life in `file`, once it is certain that it can."""
    if not file.is_file():
        raise NotPlayedError(f"there is no file {file}")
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
    status, output = run(program, READS, {KEPT_LIVES: str(file)})
    if status != ALL_PASSED:
        raise NotPlayedError(f"the file holds no life, or the test program does not start\n{output}")
    return Player(program, folder)


def lines_of(life: str) -> tuple[list[str], list[str]]:
    """The lines of the header of a life and those of its steps, without comments."""
    lines = [line for line in (line.partition(COMMENT)[0].strip() for line in life.splitlines()) if line]
    header = [line for line in lines if line.split()[0] in HEADER]
    return header, [line for line in lines if line.split()[0] not in HEADER]


def shortest(steps: list[str], still_wrong: Callable[[list[str]], bool]) -> list[str]:
    """Takes out of `steps` as many as it can while `still_wrong` holds: first halves, then smaller parts, and single
    ones until no one of them can go."""
    size = max(1, len(steps) // 2)
    while steps:
        before = len(steps)
        # From the end, since what comes after a finding is often not needed.
        for first in range((len(steps) - 1) // size * size, -1, -size):
            left = steps[:first] + steps[first + size :]
            if still_wrong(left):
                steps = left
        if size == 1 and len(steps) == before:
            break
        size = max(1, size // 2)
    return steps


def shorten(player: Player, life: str, wrong: str, new: Path) -> None:
    """Writes to `new` the life with the steps it needs to go wrong in the same way."""
    header, steps = lines_of(life)
    asked = len(steps)
    new.write_text("\n".join([*header, *steps, ""]), encoding="utf-8")

    def still_wrong(left: list[str]) -> bool:
        # A life has a step at least.
        if not left:
            return False
        shorter = "\n".join([*header, *left, ""])
        if player.play(shorter).wrong != wrong:
            return False
        new.write_text(shorter, encoding="utf-8")
        print(f"it still goes wrong; steps left: {len(left)}", flush=True)
        return True

    try:
        steps = shortest(steps, still_wrong)
    except KeyboardInterrupt:
        steps = lines_of(new.read_text(encoding="utf-8"))[1]
        print("stopped: a shorter life may do")
    print(f"{new}: steps left: {len(steps)} of {asked}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="play_life.py", description=__doc__.splitlines()[0])
    parser.add_argument("file", type=Path)
    parser.add_argument("--shorten", type=Path, metavar="NEW_FILE")
    arguments = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="play-life-") as folder:
        try:
            player = player_of(arguments.file.resolve(), Path(folder))
            life = arguments.file.read_text(encoding="utf-8")
        except (NotPlayedError, UnicodeDecodeError) as error:
            print(f"NOT PLAYED: {error}")
            return NOT_PLAYED
        outcome = player.play(life)
        print(outcome.output)
        if outcome.wrong is None:
            print("the life comes to its end as the text says")
            return ENDS_WELL
        print(f"THE LIFE GOES WRONG: {outcome.wrong}", flush=True)
        if arguments.shorten:
            shorten(player, life, outcome.wrong, arguments.shorten)
        return GOES_WRONG


if __name__ == "__main__":
    sys.exit(main())

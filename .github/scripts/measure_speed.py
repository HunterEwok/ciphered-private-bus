#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Compares how many instructions the operations of the library take in this commit and in another.

  measure_speed.py BASE [--folder FOLDER] [--summary FILE]

BASE is the commit to compare with, such as the one a change starts from. The operations and how much
each may grow are in .github/measurements.toml, under `speed`. The check fails when an operation grows
beyond its limit, unless the change adds an entry of accepted growth for it; an entry that BASE already
has counts no more.

Both libraries are built as they are released, by tools/build_core_library.sh, each with the functions of
both headers. The program tools/speed repeats an operation in the group simulator under Valgrind's
callgrind, which counts the instructions of the named functions and of all they call. A run without the
operation is subtracted, so only the operation is left. The program is that of this commit with either
library, so that nothing but the library differs. Only if the headers of include/ differ does BASE run
with its own program, since a program fits one form of the interface.

The count does not say how long an operation takes: a cache that is missed or a branch that is guessed
wrong costs time and no instruction.

With --summary the table is added to FILE as well, such as the summary of a job of GitHub Actions. It
needs valgrind and the toolchain of rust-toolchain.toml.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONFIG = Path(".github") / "measurements.toml"
PROGRAM_FOLDER = Path("tools") / "speed"
PROGRAM = "cpb-speed"
INTERFACE = "include"
SUITE_OF_BOTH_HEADERS = {"CPB_CONFORMANCE_SUITE": "application-protocols"}
COUNT_LINE = re.compile(r"^==\d+== Collected : (?P<count>\d+)$", re.MULTILINE)
# What the program prints once every operation has succeeded.
DONE = "done"
WHOLE = 100
MILLION = 1_000_000


class SpeedError(Exception):
    """The operations could not be read or measured."""


@dataclass(frozen=True)
class Run:
    """One run of the program: its arguments, and the functions whose instructions are counted."""

    program: str
    times: int
    data_bytes: int
    counts: str


@dataclass(frozen=True)
class Operation:
    """An operation, and how much its count may grow in one change; without a limit it is only shown."""

    name: str
    program: str
    times: int
    data_bytes: int
    counts: str
    growth_limit_percent: int | None

    @property
    def repeated(self) -> Run:
        return Run(self.program, self.times, self.data_bytes, self.counts)

    @property
    def without(self) -> Run:
        """The run that makes the same group and repeats nothing."""
        return Run(self.program, 0, 0, self.counts)


@dataclass(frozen=True)
class Accepted:
    """A growth above the limit that is meant."""

    operation: str
    percent: int
    reason: str


@dataclass(frozen=True)
class Speed:
    """The part of measurements.toml about speed."""

    operations: list[Operation]
    accepted: list[Accepted]


@dataclass(frozen=True)
class Side:
    """One of the two commits: the program linked with its library."""

    program: Path


def accepted_of(table: dict[str, object]) -> list[Accepted]:
    """The growth that one entry accepts, for each of its operations."""
    names, percent, reason = table["operations"], table["percent"], table["reason"]
    if not isinstance(names, list) or not names:
        raise SpeedError(f"{CONFIG}: an entry of accepted growth names no list of operations")
    if type(percent) is not int or percent <= 0:
        raise SpeedError(f"{CONFIG}: the accepted growth of {names} is not a positive whole number")
    if not isinstance(reason, str) or not reason.strip():
        raise SpeedError(f"{CONFIG}: the accepted growth of {names} has no reason")
    return [Accepted(name, percent, reason) for name in names]


def read_speed(text: str) -> Speed:
    """Reads the operations and the accepted growth. A commit from before this check has neither."""
    table = tomllib.loads(text).get("speed", {})
    try:
        operations = [
            Operation(
                entry["name"],
                entry["program"],
                entry["times"],
                entry["bytes"],
                entry["counts"],
                entry.get("growth_limit_percent"),
            )
            for entry in table.get("operation", [])
        ]
        accepted = [growth for entry in table.get("accepted_growth", []) for growth in accepted_of(entry)]
    except KeyError as error:
        raise SpeedError(f"{CONFIG}: an entry under speed has no {error}") from error
    names = [operation.name for operation in operations]
    if len(set(names)) != len(names):
        raise SpeedError(f"{CONFIG}: two operations have one name")
    unknown = {entry.operation for entry in accepted} - set(names)
    if unknown:
        raise SpeedError(f"{CONFIG}: growth is accepted for {', '.join(sorted(unknown))}, which is no operation")
    if len({entry.operation for entry in accepted}) != len(accepted):
        raise SpeedError(f"{CONFIG}: growth is accepted twice for one operation")
    return Speed(operations, accepted)


def new_accepted(head: Speed, base: Speed) -> dict[str, Accepted]:
    """The accepted growth that this commit adds, by operation: what BASE has was for a change before it."""
    return {entry.operation: entry for entry in head.accepted if entry not in base.accepted}


def run_command(command: list[str], folder: Path, **variables: str) -> str:
    ended = subprocess.run(
        command,
        cwd=folder,
        env={**os.environ, **variables},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    if ended.returncode:
        raise SpeedError(f"{' '.join(command)} ended with status {ended.returncode}:\n{ended.stdout}")
    return ended.stdout


def git(*arguments: str) -> str:
    return run_command(["git", *arguments], ROOT).strip()


def build_library(commit: str, folder: Path) -> Path:
    script = str(ROOT / "tools" / "build_core_library.sh")
    run_command(["sh", script, commit, str(folder)], ROOT, CPB_REPOSITORY=str(ROOT), **SUITE_OF_BOTH_HEADERS)
    return folder


def build_program(sources: Path, library: Path, folder: Path) -> Side:
    """Builds the program of a checkout with one library; it finds the library again by its own path."""
    run_command(
        ["cargo", "build", "--release", "--locked", "--target-dir", str(folder)],
        sources / PROGRAM_FOLDER,
        CPB_LIBRARY_DIR=str(library),
    )
    return Side(folder / "release" / PROGRAM)


def sources_for(base: str, head: str, folder: Path) -> Path:
    """The checkout whose program runs with the library of BASE."""
    if not git("diff", "--name-only", base, head, "--", INTERFACE):
        return ROOT
    if not git("ls-tree", "--name-only", base, "--", str(PROGRAM_FOLDER)):
        raise SpeedError(f"the interface differs from {base}, and that commit has no {PROGRAM_FOLDER}")
    run_command(["git", "init", "--quiet", str(folder)], ROOT)
    run_command(["git", "fetch", "--quiet", "--depth", "1", str(ROOT), base], folder)
    run_command(["git", "-c", "advice.detachedHead=false", "checkout", "--quiet", "FETCH_HEAD"], folder)
    return folder


def count(side: Side, run: Run) -> int:
    """The instructions of one run, or an error if the program did not succeed or nothing was counted."""
    program = [str(side.program), *run.program.split(), str(run.times), str(run.data_bytes)]
    with tempfile.TemporaryDirectory() as folder:
        output = run_command(
            [
                "valgrind",
                "--tool=callgrind",
                f"--callgrind-out-file={folder}/counts",
                "--collect-atstart=no",
                f"--toggle-collect={run.counts}",
                *program,
            ],
            side.program.parent,
        )
    counted = COUNT_LINE.search(output)
    if DONE not in output.splitlines() or not counted or not int(counted["count"]):
        raise SpeedError(f"{' '.join(program)} counted nothing:\n{output}")
    return int(counted["count"])


def count_all(sides: list[Side], operations: list[Operation], jobs: int) -> list[dict[Run, int]]:
    """The instructions of every run of the operations, for each side."""
    runs = sorted({run for operation in operations for run in (operation.repeated, operation.without)}, key=str)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        counting = [{run: pool.submit(count, side, run) for run in runs} for side in sides]
        return [{run: counted.result() for run, counted in of_side.items()} for of_side in counting]


def cost(operation: Operation, counts: dict[Run, int]) -> float:
    """The instructions of one operation."""
    return (counts[operation.repeated] - counts[operation.without]) / operation.times


def growth_percent(before: float, after: float) -> float:
    if before <= 0:
        raise SpeedError("an operation takes no instructions")
    return WHOLE * (after - before) / before


@dataclass(frozen=True)
class Compared:
    """An operation in both commits."""

    operation: Operation
    before: float
    after: float
    accepted: Accepted | None

    @property
    def growth(self) -> float:
        return growth_percent(self.before, self.after)

    @property
    def limit(self) -> int | None:
        limit = self.operation.growth_limit_percent
        return max(limit, self.accepted.percent) if limit is not None and self.accepted else limit

    def error(self) -> str | None:
        if self.limit is None or self.growth <= self.limit:
            return None
        return (
            f"{self.operation.name}: {self.growth:.2f} % more instructions, above the limit of {self.limit} %. "
            f"If this is meant, add an entry of [[speed.accepted_growth]] with the reason to {CONFIG}"
        )

    def row(self) -> str:
        limit = "none" if self.limit is None else f"{self.limit} %"
        note = f" ({self.accepted.reason})" if self.accepted else ""
        return (
            f"| {self.operation.name} | {self.before / MILLION:.3f} | {self.after / MILLION:.3f} "
            f"| {self.growth:+.2f} % | {limit}{note} |"
        )


def table(compared: list[Compared], base: str) -> str:
    head = [
        f"Instructions of one operation, in millions, before ({base}) and after:",
        "",
        "| Operation | Before | After | Growth | Limit |",
        "| --- | ---: | ---: | ---: | --- |",
    ]
    return "\n".join([*head, *(line.row() for line in compared), ""])


def measure(base: str, folder: Path) -> list[Compared]:
    """Builds both libraries and counts every operation with each."""
    head = git("rev-parse", "HEAD")
    speed = read_speed((ROOT / CONFIG).read_text(encoding="utf-8"))
    if not speed.operations:
        raise SpeedError(f"{CONFIG} names no operation")
    accepted = new_accepted(speed, read_speed(git("show", f"{base}:{CONFIG.as_posix()}")))
    folder.mkdir(parents=True, exist_ok=True)
    sources = sources_for(base, head, folder / "base")
    base_side = build_program(sources, build_library(base, folder / "base-library"), folder / "base-program")
    head_side = build_program(ROOT, build_library(head, folder / "head-library"), folder / "head-program")
    before, after = count_all([base_side, head_side], speed.operations, len(os.sched_getaffinity(0)))
    return [
        Compared(operation, cost(operation, before), cost(operation, after), accepted.get(operation.name))
        for operation in speed.operations
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", maxsplit=1)[0])
    parser.add_argument("base", help="the commit to compare with")
    parser.add_argument("--folder", type=Path, help="where to build; a temporary folder without it")
    parser.add_argument("--summary", type=Path, help="a file to add the table to")
    arguments = parser.parse_args(argv)
    try:
        base = git("rev-parse", "--verify", f"{arguments.base}^{{commit}}")
        with tempfile.TemporaryDirectory() as temporary:
            compared = measure(base, (arguments.folder or Path(temporary)).resolve())
    except SpeedError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    text = table(compared, base)
    print(text)
    if arguments.summary:
        with arguments.summary.open("a", encoding="utf-8") as summary:
            summary.write(text)
    errors = [error for error in (line.error() for line in compared) if error]
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

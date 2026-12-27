# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""What tools/run_random_tests.py and tools/run_memory_checks.py keep of their findings: which of them are of
one kind, and the folder that holds the first cases of each kind."""

from __future__ import annotations

import json
import re
import shutil
import threading
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

# So many cases of a kind are kept; the others are counted.
CASES_KEPT = 5
FIRST_CASE = "case-1"
KINDS_FILE = "kinds.json"
# What a run writes of itself at its end, in its folder.
RESULT_FILE = "result.json"
# The end of the output that a case keeps.
OUTPUT_CHARACTERS = 200_000
# A kind is told from the others by the beginning of what was observed.
KIND_CHARACTERS = 300
# A place in the code tells kinds apart; the other numbers do not.
NUMBER = re.compile(r"(?P<place>\S+\.\w+:\d+:\d+)|0x[0-9A-Fa-f]+|\d+")
# What a fuzzer says of the input that failed: the state the device was in and the changes that made the input are as
# chance had them, and only the message is of the kind.
CHANGED_INPUT = re.compile(
    r"(?P<suite>\bsuite 0x[0-9A-Fa-f]+, )(?:[^()]*?, )?input \d+ \((?P<message>[^()]*?),? changed by \[[^\]]*\]\)"
)
MOVES_OF_A_LIFE = re.compile(r" with a \w+ host and the moves \[[^\]]*\]")
# What a result line adds to what a check observed, and what the text of a failure in another line does not have.
BROKEN_RULES = "; rules of the interface broken: "
ESCAPED = re.compile(r"\\+(?P<character>.)")
# The calls that a result line lists, as many as the run made: a kind is which they are, not how often.
CALL = re.compile(r"cpb_\w+ returned \w+")
# What repeats a finding, at the beginning of its result line (tests/README.md).
SETTING = re.compile(r"(CPB_FUZZ_\w+)=(\w+)[ :]")
PROGRESS = re.compile(r"(?P<test>\S+): (?P<given>\d+) of \d+ inputs")
# How many inputs a target has had, in the lines that libFuzzer prints as it goes.
INPUTS_OF_A_TARGET = re.compile(r"^#(\d+)\s", re.MULTILINE)
# The line in which a program says why it failed, the most telling first.
FAILURES = (
    re.compile(r"^.*panicked at .*(?:\n.*)?$", re.MULTILINE),
    re.compile(r"^SUMMARY: .*$", re.MULTILINE),
    re.compile(r"^Error: .*$", re.MULTILINE),
    re.compile(r"^.*ERROR: .*$", re.MULTILINE),
)


@dataclass(frozen=True)
class Case:
    """One finding: the test, its failed check as the result line has it, and the command that repeats it."""

    test: str
    check: dict[str, object]
    repeat: str
    output: str
    variables: dict[str, str] = field(default_factory=dict)
    input: Path | None = None
    # A report of a memory checker is of the same kind in whatever test it appears.
    in_any_test: bool = False

    def kind(self) -> tuple[str, ...]:
        observed = without_chance(str(self.check["observed"]))
        calls = sorted({without_numbers(call) for call in CALL.findall(observed)})
        said = "; ".join(calls) if calls else without_numbers(observed)
        section, expected = str(self.check.get("section", "")), without_numbers(str(self.check.get("expected", "")))
        test = "" if self.in_any_test else self.test
        return test, section, expected[:KIND_CHARACTERS], said[:KIND_CHARACTERS]


@dataclass
class Kind:
    """The findings of one kind."""

    number: int
    first: Case
    cases: int = 0
    tests: set[str] = field(default_factory=set)

    def line(self) -> str:
        observed = " ".join(str(self.first.check["observed"]).split())
        tests = f", tests {len(self.tests)}" if self.first.in_any_test else ""
        return f"kind {self.number}, cases {self.cases}{tests}: {self.first.test}: {observed}"

    def told(self) -> dict[str, object]:
        """The kind for a program that follows several runs: equal kinds of two runs have equal names."""
        return {
            "number": self.number,
            "name": " | ".join(self.first.kind()),
            "cases": self.cases,
            "tests": len(self.tests),
            "first": {
                "test": self.first.test,
                **{name: str(value) for name, value in self.first.check.items()},
                "repeat": self.first.repeat,
                "input": self.first.input.name if self.first.input else "",
            },
        }


@dataclass
class Findings:
    """The findings of a run, by kind, and their folder."""

    folder: Path
    kinds: dict[tuple[str, ...], Kind] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def add(self, case: Case) -> tuple[Kind, Path | None]:
        """Counts a finding; gives its kind, and the folder of the case if it is kept."""
        with self.lock:
            kind = self.kinds.setdefault(case.kind(), Kind(len(self.kinds) + 1, case))
            kind.cases += 1
            kind.tests.add(case.test)
            place = None
            if kind.cases <= CASES_KEPT:
                place = self.folder / f"kind-{kind.number}" / f"case-{kind.cases}"
                write_case(place, case)
            (self.folder / "kinds.txt").write_text("\n".join(self.lines()) + "\n")
            (self.folder / KINDS_FILE).write_text(json.dumps([each.told() for each in self.kinds.values()], indent=1))
            return kind, place

    def lines(self) -> list[str]:
        return [kind.line() for kind in self.kinds.values()]

    def listed(self) -> list[str]:
        with self.lock:
            return self.lines() or ["no findings"]

    def of_test(self, test: str) -> int:
        with self.lock:
            return sum(kind.cases for kind in self.kinds.values() if kind.first.test == test)

    def count(self) -> str:
        with self.lock:
            return f"{sum(kind.cases for kind in self.kinds.values())} findings of {len(self.kinds)} kinds"


def without_numbers(text: str) -> str:
    return NUMBER.sub(lambda number: number["place"] or "#", text)


def without_chance(observed: str) -> str:
    """What was observed without what differs from one random run to the next, whatever was found."""
    observed = CHANGED_INPUT.sub(lambda found: f"{found['suite']}{found['message']}", observed)
    return MOVES_OF_A_LIFE.sub("", observed)


def in_one_line(text: str) -> str:
    """A text without line breaks and without the marks before characters, which it has inside another text."""
    plain = ESCAPED.sub(lambda mark: " " if mark["character"] == "n" else mark["character"], text)
    return " ".join(plain.split())


def without_repeats(checks: Sequence[dict[str, object]]) -> list[dict[str, object]]:
    """The failed checks of one round, but not those that another line tells of too: a check that fails inside a
    schedule writes a line of its own, and the line of the schedule, which says how to repeat it, has its text."""
    told = [in_one_line(str(check["observed"])) for check in checks if variables_in(str(check["observed"]))]

    def is_told(check: dict[str, object]) -> bool:
        observed = str(check["observed"])
        text = in_one_line(observed.partition(BROKEN_RULES)[0])
        return not variables_in(observed) and bool(text) and any(text in each for each in told)

    return [check for check in checks if not is_told(check)]


def write_case(place: Path, case: Case) -> None:
    place.mkdir(parents=True)
    lines = [f"test: {case.test}", *(f"{name}: {text}" for name, text in case.check.items())]
    (place / "finding.txt").write_text("\n".join([*lines, f"to repeat it: {case.repeat}"]) + "\n")
    (place / "output.txt").write_text(case.output)
    if case.input:
        shutil.copyfile(case.input, place / case.input.name)


def write_result(folder: Path, result: dict[str, object]) -> None:
    (folder / RESULT_FILE).write_text(json.dumps(result, indent=1) + "\n")


def failed_checks(results: Path) -> list[dict[str, object]]:
    """The failed checks among the result lines of a round."""
    if not results.exists():
        return []
    # A process that was ended may have left half a line.
    lines = [line for line in results.read_text(errors="replace").splitlines() if line.endswith("}")]
    return [check for check in map(json.loads, lines) if check["outcome"] == "failed"]


def variables_in(observed: str) -> dict[str, str]:
    """The variables at the beginning of a result line, which repeat its finding; none if it has none."""
    found: dict[str, str] = {}
    at = 0
    while setting := SETTING.match(observed, at):
        found[setting[1]] = setting[2]
        at = setting.end()
    return found


def inputs_given(progress: Path) -> int:
    """The inputs that a round gave in all its parts: a part begins its count anew."""
    if not progress.exists():
        return 0
    given = [int(note["given"]) for note in map(PROGRESS.fullmatch, progress.read_text().splitlines()) if note]
    following = [*given, 0][1:]
    return sum(count for count, after in zip(given, following, strict=True) if after <= count)


def inputs_of_a_target(output: Path) -> int:
    """The inputs that a target has had, by what it has printed so far."""
    if not output.exists():
        return 0
    counts = INPUTS_OF_A_TARGET.findall(output.read_text(errors="replace"))
    return int(counts[-1]) if counts else 0


def failure_in(output: str, status: int) -> str:
    """The line of the output of a program that says why it failed, else the last line that says anything."""
    for pattern in FAILURES:
        if found := pattern.search(output):
            return found[0]
    said = [line for line in output.splitlines() if line.strip()]
    return f"ended with status {status}, the last line of the output: {said[-1] if said else 'none'}"


def end_of(path: Path) -> str:
    return path.read_text(errors="replace")[-OUTPUT_CHARACTERS:]


def remove(folder: Path) -> None:
    shutil.rmtree(folder, ignore_errors=True)

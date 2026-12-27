# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""What the check scripts of bus.ivy share: reads the model and runs the tool on it.

Every condition of the model has an address: the comment above it says which sentence of the goals it
states, or which property it helps to prove. A step has the section it follows in brackets in its
comment. The scripts print the address with each result, and `addresses_of` refuses a model with a
condition or a step that has none.
"""

from __future__ import annotations

import os
import re
import resource
import subprocess
import time
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

MODEL = Path(__file__).resolve().parent / "bus.ivy"
START = "start"
PROPERTIES_BEGIN = "# Properties: the axioms"
PROPERTIES_END = "# Auxiliary conditions of the inductive invariant"
BLOCK_END = "\n}\n"

ASSERTION_NAME = re.compile(r"assert \[(\w+)\]")
CONDITION_NAME = re.compile(r"^invariant \[(\w+)\]", re.MULTILINE)
EXPORTED_STEP = re.compile(r"^export (\w+)$", re.MULTILINE)

COMMENTED_CONDITION = re.compile(r"((?:^ *#.*\n)*)^ *(?:invariant|assert) \[(\w+)\]", re.MULTILINE)
COMMENTED_STEP = re.compile(r"((?:^#.*\n)*)^action (\w+)\(", re.MULTILINE)
PLACE_IN_THE_GOALS = (
    r"(?:axiom|goal|Assumption) \d+|Group Life Cycle, step \d+|System Components|Residual risk"
    r"|Outside the Bus"
)
CONDITION_ADDRESS = re.compile(rf"((?:{PLACE_IN_THE_GOALS}): .+?|helps \w+)(?:\.(?: |$)| \(|$)")
RUN_ADDRESS = re.compile(rf"(?:{PLACE_IN_THE_GOALS}): .")
HELPED_CONDITION = re.compile(r"helps (\w+)")
STEP_ADDRESS = re.compile(r"\(((?:Goals|Assumption|Format|API)\b[^()]*)\)")

INITIALIZATION = "Initialization must establish the invariant"
STEP_LINE = re.compile(r"^\s*\(internal\) (?:ext:)?(\w+)\s*$")
ASSERTIONS_OF_STEP = re.compile(r"^\s*in action (\w+) when called from ")
RESULT_LINE = re.compile(r": line (\d+): (\w+).* (PASS|FAIL)\s*$")
KIB_IN_A_MIB = 1024
TOOL_ERROR = re.compile(r"error: (?!failed checks)")


class ModelError(Exception):
    """The model does not have the text that a script asks for, or the tool did not read it."""


@dataclass(frozen=True)
class Check:
    """One result of the tool: a condition after a step or at the start."""

    step: str
    condition: str
    line: int
    result: str


def properties_of(model: str) -> list[str]:
    """Names the properties, which stand before the auxiliary conditions, and the assertions."""
    properties, mark, _ = model.partition(PROPERTIES_END)
    if not mark:
        raise ModelError(f"the model does not have the line: {PROPERTIES_END}")
    return [*CONDITION_NAME.findall(properties), *ASSERTION_NAME.findall(model)]


def text_of_comment(comment: str) -> str:
    return " ".join(line.strip().removeprefix("#").strip() for line in comment.splitlines())


def addresses_of(model: str) -> dict[str, str]:
    """Gives the address of each condition and of each exported step, by its name."""
    addresses = {}
    without = []
    conditions = COMMENTED_CONDITION.findall(model)
    for comment, name in conditions:
        if match := CONDITION_ADDRESS.match(text_of_comment(comment)):
            addresses[name] = match[1]
        else:
            without.append(name)
    comments_of_steps = {name: text_of_comment(text) for text, name in COMMENTED_STEP.findall(model)}
    for step in EXPORTED_STEP.findall(model):
        if match := STEP_ADDRESS.search(comments_of_steps.get(step, "")):
            addresses[step] = match[1]
        else:
            without.append(step)
    if without:
        raise ModelError(f"no address in the comment above: {', '.join(without)}")
    properties = set(properties_of(model))
    for _, name in conditions:
        helped = HELPED_CONDITION.fullmatch(addresses[name])
        if helped and helped[1] not in properties:
            raise ModelError(f"{name} helps {helped[1]}, which is no property of the model")
        if helped and name in properties:
            raise ModelError(f"the property {name} has no place in the goals")
    return addresses


def part_of(model: str, first_words: str) -> tuple[int, int]:
    """Gives where a declaration begins and where the block or paragraph it opens ends."""
    if model.count(first_words) != 1:
        raise ModelError(f"not one declaration begins with: {first_words}")
    begin = model.index(first_words)
    end_mark = BLOCK_END if first_words.startswith("action ") else "\n\n"
    return begin, model.index(end_mark, begin)


def without_rule(model: str, part: str, rule: str, instead: str) -> str:
    """Gives the model with one rule of a declaration taken away or replaced."""
    begin, end = part_of(model, part)
    text = model[begin:end]
    if text.count(rule) != 1:
        raise ModelError(f"{part} does not have once: {rule.strip()}")
    return model[:begin] + text.replace(rule, instead) + model[end:]


def read_checks(source: str, output: Iterator[str]) -> Iterator[Check]:
    """Reads the output of the tool line by line, so that each check is given once it is done."""
    lines = source.split("\n")
    step = START
    for text in output:
        if INITIALIZATION in text:
            step = START
        elif match := STEP_LINE.match(text) or ASSERTIONS_OF_STEP.match(text):
            step = match[1]
        elif match := RESULT_LINE.search(text):
            line, condition = int(match[1]), match[2]
            if condition == "guarantee":  # the tool gives an assertion by its line alone
                condition = ASSERTION_NAME.search(lines[line - 1])[1]
            yield Check(step, condition, line, match[3])


def run_ivy(variant: str, name: str, folder: Path, step: str | None = None) -> dict:
    """Runs the tool on a variant and gives the result of each check by its step and condition."""
    path = folder / f"{name}.ivy"
    path.write_text(variant, encoding="utf-8")
    command = ["ivy_check", *([f"action={step}"] if step else []), path.name]
    run = subprocess.run(command, cwd=folder, capture_output=True, text=True, check=False)
    (folder / f"{name}.out").write_text(run.stdout + run.stderr, encoding="utf-8")
    if TOOL_ERROR.search(run.stdout + run.stderr):
        raise ModelError(f"the tool did not read {name}: {run.stdout[-300:]}{run.stderr[-300:]}")
    checks = read_checks(variant, iter(run.stdout.splitlines()))
    return {(check.step, check.condition): check.result for check in checks}


def default_jobs() -> int:
    """Half of the processors, so that the machine stays free for other work."""
    return max(1, (os.cpu_count() or 1) // 2)


def run_together(jobs: int, run: Callable, items: Iterable, size: Callable | None = None) -> Iterator[tuple]:
    """Runs a check for several items at a time and gives each with its result, in their order.

    With `size` the largest items start first, so that no long check is left alone at the end.
    """
    items = list(items)
    order = sorted(range(len(items)), key=lambda place: -size(items[place]) if size else place)
    pool = ThreadPoolExecutor(jobs)
    try:
        started = {place: pool.submit(run, items[place]) for place in order}
        for place, item in enumerate(items):
            yield item, started[place].result()
    finally:
        # After an interrupt no further check begins.
        pool.shutdown(cancel_futures=True)


def print_memory() -> None:
    largest = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss // KIB_IN_A_MIB
    print(f"memory of the largest process of the tool: {largest} MiB")


class Report:
    """Prints one line for each result and counts them."""

    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0

    def add(self, check: str, address: str, result: str | None, expected: str = "FAIL", when: str = "") -> None:
        line = f"{check} ({address})" + (f", when {when}" if when else "")
        if result == expected:
            self.passed += 1
            print(f"PASS {line}", flush=True)
        else:
            self.failed += 1
            print(f"FAIL {line}: expected {expected}, the tool says {result}", flush=True)

    def add_error(self, error: ModelError) -> None:
        self.failed += 1
        print(f"error: {error}", flush=True)

    def end(self, counted: str) -> int:
        """Prints the last lines and gives the exit status."""
        print_memory()
        print(f"{counted}: {self.passed + self.failed}, as they must be: {self.passed}")
        print("SOME FAILED" if self.failed else "ALL PASS")
        return 1 if self.failed else 0


def time_part(report: Report, part: str, check: Callable[[], None]) -> None:
    """Runs a part of a script and says how long it took and how many results it gave."""
    begin = time.monotonic()
    before = report.passed + report.failed
    try:
        check()
    except ModelError as error:
        report.add_error(error)
    done = report.passed + report.failed - before
    print(f"time of {part}: {time.monotonic() - begin:.0f} s for {done}", flush=True)

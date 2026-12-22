#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Shows that the proof of bus.ivy is not an empty one: checks that must fail do fail.

- start: the axioms hold together and the start exists, so the condition `false` fails there.
- steps: every step can happen in a state where all conditions of the invariant hold, so the
  assertion `false` at its end fails; so it does at the end of each branch of a step.
- order: `<=` of an ordered type is "less or equal", neither more nor less.
- breakages: with one rule of a step taken away, the property that rests on it fails.

Every control is a variant of bus.ivy made here by one named change. Prints one PASS or FAIL line
for each control, PASS meaning that it failed as it must, and at the end ALL PASS or SOME FAILED.

Run: python3 models/bus-ivy/bus_ivy_controls.py [--model FILE] [--keep DIRECTORY]
It needs ivy_check of the package ms-ivy on the PATH.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

MODEL = Path(__file__).resolve().parent / "bus.ivy"
START = "start"
BLOCK_END = "\n}\n"

INITIALIZATION = "Initialization must establish the invariant"
STEP_LINE = re.compile(r"^\s*\(internal\) (?:ext:)?(\w+)\s*$")
ASSERTIONS_OF_STEP = re.compile(r"^\s*in action (\w+) when called from ")
RESULT_LINE = re.compile(r": line (\d+): (\w+).* (PASS|FAIL)\s*$")
ASSERTION_NAME = re.compile(r"assert \[(\w+)\]")
EXPORTED_STEP = re.compile(r"^export (\w+)$", re.MULTILINE)
TOOL_ERROR = re.compile(r"error: (?!failed checks)")


class ControlError(Exception):
    """The model does not have the text that a control changes, or the tool did not read it."""


@dataclass(frozen=True)
class Breakage:
    """One rule taken away from a part of the model, and the property that fails without it."""

    goal: str
    part: str  # the first words of the declaration that has the rule
    rule: str
    without: str
    step: str
    condition: str


BREAKAGES = (
    Breakage(
        goal="axiom 1: a packet is taken only from a sender with permission",
        part="action take_setup(",
        rule="may_send(s, session_device(n), d) & ",
        without="",
        step="take_setup",
        condition="takes_only_as_permitted",
    ),
    Breakage(
        goal="axiom 5: a group state never goes back",
        part="definition later_than_held(",
        rule=" & later_state(S, T)",
        without="",
        step="take_state_as_member",
        condition="no_state_rollback",
    ),
    Breakage(
        goal="axiom 6: a packet is taken at most once",
        part="action take_data(",
        rule="~packet_taken(d, n, t, p) & ",
        without="",
        step="take_data",
        condition="packet_taken_at_most_once",
    ),
    Breakage(
        goal="goal 2: a group member is named by its group state",
        part="action take_state_as_member(",
        rule="state_names(s, d) & ",
        without="",
        step="take_state_as_member",
        condition="members_are_named_by_the_state",
    ),
    Breakage(
        goal="goal 3: transfers end with the group state",
        part="action hold_state(",
        rule=";\n    call end_transfers(d)",
        without="",
        step="take_state_as_member",
        condition="receiver_transfer_is_of_this_session_and_state",
    ),
    Breakage(
        goal="goal 4: nothing beyond the limit of the receiver",
        part="action take_data(",
        rule="    require taken_limit(d, n, t, L) -> p <= L;\n",
        without="",
        step="take_data",
        condition="within_length_and_limit",
    ),
    Breakage(
        goal="goal 8: a compromise does not expose ended sessions",
        part="action attacker_compromises_device(",
        rule="| current_session(d, M)",
        without="| begun_by_device(M) & session_device(M) = d",
        step="attacker_compromises_device",
        condition="ended_sessions_stay_unexposed",
    ),
    Breakage(
        goal="goal 8: a copied key is refused for good",
        part="action take_session(",
        rule="    require ~refuses(d, session_device(n));\n",
        without="",
        step="take_session",
        condition="refused_for_good",
    ),
    Breakage(
        goal="goal 9: a new session waits for a certificate",
        part="action end_session(",
        rule="    ready(d) := ready(d) & role(d) = host;\n",
        without="",
        step="start_session",
        condition="ready_only_with_a_certificate_of_this_session",
    ),
    Breakage(
        goal="goal 10: only the group owner closes the group",
        part="action take_closure(",
        rule=" & closure_signed(g)",
        without="",
        step="take_closure",
        condition="closure_is_approved_by_the_owner",
    ),
)

# In the words of the model, a condition on an ordered type and whether it holds.
ORDER_CONTROLS = (
    ("control_at_most_is_more_than_less", "X:epoch <= Y -> X < Y", "FAIL"),
    ("control_at_most_is_not_anything", "X:epoch <= Y", "FAIL"),
    ("control_at_most_is_less_or_equal", "X:epoch <= Y <-> (X < Y | X = Y)", "PASS"),
)


def part_of(model: str, first_words: str) -> tuple[int, int]:
    """Gives where a declaration begins and where the block or paragraph it opens ends."""
    if model.count(first_words) != 1:
        raise ControlError(f"not one declaration begins with: {first_words}")
    begin = model.index(first_words)
    end_mark = BLOCK_END if first_words.startswith("action ") else "\n\n"
    return begin, model.index(end_mark, begin)


def break_rule(model: str, breakage: Breakage) -> str:
    begin, end = part_of(model, breakage.part)
    part = model[begin:end]
    if part.count(breakage.rule) != 1:
        raise ControlError(f"{breakage.part} does not have once: {breakage.rule.strip()}")
    return model[:begin] + part.replace(breakage.rule, breakage.without) + model[end:]


def with_false_at_the_end(model: str, step: str) -> tuple[str, list[str]]:
    _, end = part_of(model, f"action {step}(")
    name = f"control_{step}"
    return model[:end] + f";\n    assert [{name}] false" + model[end:], [name]


def with_false_in_branches(model: str, step: str) -> tuple[str, list[str]]:
    """Puts `assert false` at the end of each branch of a step, whose braces are indented once."""
    begin, end = part_of(model, f"action {step}(")
    names: list[str] = []
    lines: list[str] = []
    for line in model[begin:end].split("\n"):
        if re.match(r"^    \}", line):
            names.append(f"control_{step}_branch_{'then' if 'else' in line else 'otherwise'}")
            lines[-1] += ";"
            lines.append(f"        assert [{names[-1]}] false")
        lines.append(line)
    return model[:begin] + "\n".join(lines) + model[end:], names


def run_ivy(variant: str, name: str, folder: Path, step: str | None = None) -> dict:
    """Runs the tool on a variant and gives the result of each check by its step and condition."""
    path = folder / f"{name}.ivy"
    path.write_text(variant, encoding="utf-8")
    command = ["ivy_check", *([f"action={step}"] if step else []), path.name]
    run = subprocess.run(command, cwd=folder, capture_output=True, text=True, check=False)
    (folder / f"{name}.out").write_text(run.stdout + run.stderr, encoding="utf-8")
    if TOOL_ERROR.search(run.stdout + run.stderr):
        raise ControlError(f"the tool did not read {name}: {run.stdout[-300:]}{run.stderr[-300:]}")
    source = variant.split("\n")
    results = {}
    current = START
    for line in run.stdout.split("\n"):
        if INITIALIZATION in line:
            current = START
        elif match := STEP_LINE.match(line) or ASSERTIONS_OF_STEP.match(line):
            current = match[1]
        elif match := RESULT_LINE.search(line):
            condition = match[2]
            if condition == "guarantee":
                condition = ASSERTION_NAME.search(source[int(match[1]) - 1])[1]
            results[current, condition] = match[3]
    return results


class Report:
    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0

    def add(self, control: str, result: str | None, expected: str = "FAIL") -> None:
        if result == expected:
            self.passed += 1
            print(f"PASS {control}", flush=True)
        else:
            self.failed += 1
            print(f"FAIL {control}: expected {expected}, the tool says {result}", flush=True)


def check_start_and_order(model: str, folder: Path, report: Report) -> None:
    conditions = [("control_start", "false", "FAIL"), *ORDER_CONTROLS]
    added = "".join(f"invariant [{name}] {text}\n" for name, text, _ in conditions)
    results = run_ivy(model + added, "control_start", folder)
    for name, _, expected in conditions:
        report.add(f"start {name}", results.get((START, name)), expected)


def check_steps(model: str, folder: Path, report: Report) -> None:
    for kind, change in (("end", with_false_at_the_end), ("branches", with_false_in_branches)):
        variant = model
        controls = []
        for step in EXPORTED_STEP.findall(model):
            variant, names = change(variant, step)
            controls += [(step, name) for name in names]
        if controls:
            results = run_ivy(variant, f"control_steps_{kind}", folder)
            for step, name in controls:
                report.add(f"step {name}", results.get((step, name)))


def check_breakages(model: str, folder: Path, report: Report) -> None:
    for breakage in BREAKAGES:
        name = f"breakage_{breakage.condition}"
        results = run_ivy(break_rule(model, breakage), name, folder, breakage.step)
        report.add(
            f"breakage {breakage.condition} ({breakage.goal})",
            results.get((breakage.step, breakage.condition)),
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", maxsplit=1)[0])
    parser.add_argument("--model", type=Path, default=MODEL)
    parser.add_argument("--keep", type=Path, help="keep the variants and the output here")
    arguments = parser.parse_args()
    model = arguments.model.read_text(encoding="utf-8")
    report = Report()
    with tempfile.TemporaryDirectory() as temporary:
        folder = arguments.keep or Path(temporary)
        folder.mkdir(parents=True, exist_ok=True)
        try:
            check_start_and_order(model, folder, report)
            check_steps(model, folder, report)
            check_breakages(model, folder, report)
        except ControlError as error:
            print(f"error: {error}")
            report.failed += 1
    print(f"controls: {report.passed + report.failed}, as they must be: {report.passed}")
    print("SOME FAILED" if report.failed else "ALL PASS")
    return 1 if report.failed else 0


if __name__ == "__main__":
    sys.exit(main())

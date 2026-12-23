#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Proves the properties of bus.ivy with Ivy.

The invariant holds at the start, every step keeps it, and every assertion inside a step holds.
Prints a line for each step as soon as it is done, then one line for each condition: a property of
the goals, an assertion, or an auxiliary condition of the invariant, with its address and with the
number of steps after which it was proved. At the end ALL PASS or SOME FAILED, with exit status 0
or 1. A check that fails is named at once.

Run: python3 models/bus-ivy/check_bus_ivy.py [--model FILE] [--keep DIRECTORY]
With --keep, writes there the whole output of the tool and a counterexample for each failure.
It needs ivy_check of the package ms-ivy on the PATH.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Iterator
from pathlib import Path

from bus_ivy_model import (
    ASSERTION_NAME,
    CONDITION_NAME,
    EXPORTED_STEP,
    MODEL,
    START,
    Check,
    ModelError,
    addresses_of,
    print_memory,
    properties_of,
    read_checks,
)

TOOL_VERSIONS = """
import importlib.metadata
import z3
print("Ivy (ms-ivy)", importlib.metadata.version("ms-ivy"))
print("Z3", z3.get_version_string())
"""
LAST_LINE_OF_THE_TOOL = "OK"


def print_versions() -> None:
    """The interpreter that ivy_check runs under has its packages."""
    tool = shutil.which("ivy_check")
    if tool is None:
        raise ModelError("ivy_check is not on the PATH")
    with open(tool, encoding="utf-8") as script:
        interpreter = script.readline().removeprefix("#!").strip()
    subprocess.run([interpreter, "-c", TOOL_VERSIONS], check=True)


def code_hash(model: str) -> str:
    """The hash of the code alone: a change of a comment or of blank space leaves it."""
    code = (re.sub(r"#.*", "", line).rstrip() for line in model.splitlines())
    return hashlib.sha256("".join(f"{line}\n" for line in code if line).encode()).hexdigest()


def expected_checks(model: str) -> Counter:
    """How many times each condition is to be proved: at the start and after each step."""
    start_states = 1
    times = start_states + len(EXPORTED_STEP.findall(model))
    expected = Counter({name: times for name in CONDITION_NAME.findall(model)})
    expected.update(ASSERTION_NAME.findall(model))
    return expected


def run_tool(path: Path, output: list[str]) -> Iterator[str]:
    """Gives the output of the tool line by line while it runs, and keeps it."""
    with subprocess.Popen(
        ["ivy_check", path.name],
        cwd=path.parent,
        env={**os.environ, "PYTHONUNBUFFERED": "1"},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    ) as tool:
        for line in tool.stdout:
            output.append(line)
            yield line
    if tool.returncode:
        output.append(f"error: exit status {tool.returncode}\n")


def print_step(step: str, results: list[str], address: str) -> None:
    failed = results.count("FAIL")
    outcome = f"FAIL step {step}: {failed} of" if failed else f"PASS step {step}:"
    print(f"{outcome} {len(results)} checks ({address})", flush=True)


def prove(path: Path, model: str, addresses: dict[str, str], output: list[str]) -> list[Check]:
    """Prints a line for each step once it is done, and each check that fails."""
    checks: list[Check] = []
    of_step: dict[str, list[str]] = defaultdict(list)
    where = {START: "the start of the model", **addresses}
    for check in read_checks(model, run_tool(path, output)):
        if checks and checks[-1].step != check.step:
            print_step(checks[-1].step, of_step.pop(checks[-1].step), where[checks[-1].step])
        checks.append(check)
        of_step[check.step].append(check.result)
        if check.result == "FAIL":
            print(f"FAIL {check.condition} at {check.step} ({addresses[check.condition]})", flush=True)
    if checks:
        print_step(checks[-1].step, of_step.pop(checks[-1].step), where[checks[-1].step])
    return checks


def print_conditions(model: str, addresses: dict[str, str], checks: list[Check]) -> bool:
    """Prints a line for each condition and says whether all of them were proved everywhere."""
    passed = Counter(check.condition for check in checks if check.result == "PASS")
    properties = set(properties_of(model))
    assertions = set(ASSERTION_NAME.findall(model))
    proved_everywhere = True
    for name, expected in expected_checks(model).items():
        kind = "assertion" if name in assertions else "property"
        if name not in properties:
            kind = "auxiliary"
        result = "PASS" if passed[name] == expected else "FAIL"
        proved_everywhere &= result == "PASS"
        print(f"{result} {kind} {name}, {passed[name]} of {expected} ({addresses[name]})")
    return proved_everywhere


def write_counterexamples(path: Path, checks: list[Check], folder: Path) -> None:
    for check in checks:
        if check.result == "PASS":
            continue
        one_step = "trace=true" if check.step == START else f"action={check.step}"
        command = ["ivy_check", "trace=true", one_step, f"assert={path.stem}:{check.line}"]
        with open(folder / f"counterexample-{check.step}-{check.condition}.txt", "w", encoding="utf-8") as trace:
            subprocess.run(
                [*command, path.name],
                cwd=path.parent,
                stdin=subprocess.DEVNULL,
                stdout=trace,
                stderr=subprocess.STDOUT,
                check=False,
            )
        print(f"counterexample written: {check.step} {check.condition}", flush=True)


def check_model(path: Path, folder: Path | None) -> bool:
    model = path.read_text(encoding="utf-8")
    print_versions()
    print(f"model code sha256 {code_hash(model)}")
    addresses = addresses_of(model)
    steps = len(EXPORTED_STEP.findall(model))
    expected = expected_checks(model).total()
    print(
        f"{len(CONDITION_NAME.findall(model))} conditions, at the start and after {steps} steps;"
        f" {len(ASSERTION_NAME.findall(model))} assertions; {expected} checks",
        flush=True,
    )

    output: list[str] = []
    begin = time.monotonic()
    checks = prove(path, model, addresses, output)
    seconds = time.monotonic() - begin
    proved = print_conditions(model, addresses, checks)
    failed = sum(check.result == "FAIL" for check in checks)
    print(f"passed {len(checks) - failed}, failed {failed}, expected {expected}")
    print(f"time of proof: {seconds:.0f} s", flush=True)
    print_memory()

    if folder is not None:
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "ivy_check.out").write_text("".join(output), encoding="utf-8")
        write_counterexamples(path, checks, folder)
    if not output or output[-1].strip() != LAST_LINE_OF_THE_TOOL:
        last_lines = [line.strip() for line in output if line.strip()][-3:]
        print("the tool did not end with OK:", *last_lines, sep="\n  ")
        return False
    return proved and failed == 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", maxsplit=1)[0])
    parser.add_argument("--model", type=Path, default=MODEL)
    parser.add_argument("--keep", type=Path, help="keep the output and the counterexamples here")
    arguments = parser.parse_args()
    try:
        proved = check_model(arguments.model.resolve(), arguments.keep)
    except ModelError as error:
        print(f"error: {error}")
        proved = False
    print("ALL PASS" if proved else "SOME FAILED")
    return 0 if proved else 1


if __name__ == "__main__":
    sys.exit(main())

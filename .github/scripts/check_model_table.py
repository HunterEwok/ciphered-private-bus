#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks the table that ties the models of the bus to the tests of a core.

tests/model.toml has one row for each of:

  * [[property]]: each `safety [name]` line of models/bus/bus.pyv;
  * [[run]]: each `sat trace` of models/bus/bus_traces.pyv.part and each `unsat trace` of
    models/bus/bus_impossible.pyv.part, by its file and its number in the file, with the comment
    above it as `says`;
  * [[keys_run]]: each `executable_` lemma of models/keys/keys.spthy;
  * [[keys_variant]]: each variant the header of models/keys/keys.spthy lists, with the lemma it
    falsifies and its description.

A [[keys_restriction]] row names a restriction of models/keys/keys.spthy that states what a device
does, and which no lemma or variant checks; only those the tests check have a row.

The program checks that every one of them has exactly one row and no row names anything else, and
that each row has exactly one status:

  * `oracle = true` (properties only): tests/conformance/src/oracle.rs names the property, as
    `property: "<name>"`, where it reports it broken;
  * `tests`: tests, as `<path>::<function>`, each a `#[test]` function of its file under tests/;
  * `awaits`: what the tests still lack to reach it; the program lists these rows;
  * `outside`: why the interface does not show it.

An impossible run with tests also says in `refused_by` how the core refuses it. A reachable run
with tests whose steps the format allows only in part says in `narrowed_by` which part the core
does not reach and why: the format is stricter there than the model.

  check_model_table.py             check the table
  check_model_table.py --coverage  also list the steps of the bus model, and the rows of
                                   docs/spec/api-trace.toml, that no test reaches by name
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "tests" / "model.toml"
BUS_MODEL = ROOT / "models" / "bus" / "bus.pyv"
REACHABLE = "bus_traces.pyv.part"
IMPOSSIBLE = "bus_impossible.pyv.part"
TRACE_FILES = (REACHABLE, IMPOSSIBLE)
KEYS_MODEL = ROOT / "models" / "keys" / "keys.spthy"
ORACLE = ROOT / "tests" / "conformance" / "src" / "oracle.rs"
API_TRACE = ROOT / "docs" / "spec" / "api-trace.toml"
CONFORMANCE_TESTS = ROOT / "tests" / "conformance" / "tests"

STATUSES = ("oracle", "tests", "awaits", "outside")
SAFETY = re.compile(r"^safety \[(\w+)\]", re.MULTILINE)
TRACE_START = re.compile(r"^(?:un)?sat trace \{")
# Lines of the comment above a trace that are not its description.
TRACE_NOTE = re.compile(r"^(?:guard|free|init):")
EXECUTABLE = re.compile(r"^lemma (executable_\w+)", re.MULTILINE)
RESTRICTION = re.compile(r"^restriction (\w+):", re.MULTILINE)
VARIANT_HEADER = " * Variants with one defect each"
VARIANT_END = " * Variants that drop one of two lines"
VARIANT_LINE = re.compile(r"^ \*   ([A-Z_]+)\s+(.*?)\s+-> (\w+)\s*$")
TEST_NAME = re.compile(r"^([\w/.-]+\.rs)::(\w+)$")
# What a test calls in place of the interface function cpb_core_<name> or cpb_tool_<name>:
# World::<name>.
CORE_FUNCTION = re.compile(r"^cpb_(?:core|tool)_(\w+)$")
LINE_COMMENT = re.compile(r"^\s*//.*$", re.MULTILINE)
STRUCTURE_MEMBER = re.compile(r"^cpb_\w+\.(\w+)$")
# What the simulator does as the application in every run, under every test: it sizes the memory,
# polls every output, delivers messages to their destinations, tells the time, answers signature
# requests, gives the tool the owner key updates it asks for and carries the group from the tool to
# its first host. A test names none of these itself.
APPLICATION_LOOP = frozenset(
    (
        "CPB_DESTINATION_ALL_DEVICES",
        "CPB_DESTINATION_DEVICE",
        "CPB_DESTINATION_REPLY",
        "CPB_MAX_HASH_LENGTH",
        "CPB_TOOL_EVENT_OWNER_KEY_UPDATES_WANTED",
        "cpb_core_get_device_key",
        "cpb_core_handle_timeout",
        "cpb_core_memory_size",
        "cpb_core_poll_deadline",
        "cpb_core_poll_event",
        "cpb_core_poll_signature_request",
        "cpb_core_poll_store",
        "cpb_core_poll_transmit",
        "cpb_core_supply_signature",
        "cpb_tool_get_group",
        "cpb_tool_give_owner_key_update",
        "cpb_tool_memory_size",
        "cpb_tool_poll_event",
        "cpb_tool_poll_key_erasure",
        "cpb_tool_poll_log",
        "cpb_tool_poll_signature_request",
        "cpb_tool_poll_store",
        "cpb_tool_poll_transmit",
        "cpb_tool_supply_signature",
        "cpb_transmit.message_length",
        "cpb_core_limits.max_message_part",
    ),
)
# Elements no test can reach, each with the reason.
OUTSIDE_TESTS = {
    "CPB_STATUS_NUMBER_EXHAUSTED": "reached only after 2^32 - 1 transfer numbers or channel packets of one session, "
    "which a run cannot send; records that would start near the end are opaque forms of the core",
}


@dataclass(frozen=True)
class Trace:
    """One trace of a trace file: its number in the file, its comment and its steps."""

    number: int
    says: str
    steps: tuple[str, ...]


@dataclass
class Result:
    """What the check found."""

    errors: list[str] = field(default_factory=list)
    awaiting: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)


def read_traces(text: str) -> list[Trace]:
    """The traces of a trace file, numbered from one in the order of the file."""
    traces: list[Trace] = []
    comment: list[str] = []
    lines = text.split("\n")
    index = 0
    while index < len(lines):
        line = lines[index]
        if line.startswith("#"):
            comment.append(line[1:].strip())
        elif TRACE_START.match(line):
            steps: list[str] = []
            index += 1
            while index < len(lines) and not lines[index].startswith("}"):
                step = lines[index].strip()
                if step and not step.startswith("assert"):
                    steps.append(step.partition("(")[0])  # a step may name its arguments
                index += 1
            says = " ".join(part for part in comment if part and not TRACE_NOTE.match(part))
            traces.append(Trace(len(traces) + 1, says, tuple(steps)))
            comment = []
        elif not line.strip():
            comment = []
        index += 1
    return traces


def read_variants(text: str) -> list[tuple[str, str, str]]:
    """The variants with one defect each the header of the keys model lists: name, lemma, says."""
    start = text.find(VARIANT_HEADER)
    end = text.find(VARIANT_END, start)
    if start < 0 or end < 0:
        return []
    variants = []
    for line in text[start:end].split("\n"):
        match = VARIANT_LINE.match(line)
        if match:
            variants.append((match.group(1), match.group(3), match.group(2)))
    return variants


def defined_tests(root: Path) -> set[str]:
    """Every `<path>::<function>` of a test function under tests/."""
    found = set()
    for path in sorted((root / "tests").rglob("*.rs")):
        relative = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r"#\[test\]\s*(?:#\[ignore[^\]]*\]\s*)?fn (\w+)", text):
            found.add(f"{relative}::{match.group(1)}")
    return found


def check_status(row: dict[str, Any], where: str, context: Context, result: Result) -> str | None:
    """The status of a row, after checking it has exactly one and that what it names exists."""
    present = [status for status in STATUSES if status in row]
    if len(present) != 1:
        result.errors.append(f"{where}: has {present or 'no status'}; it needs exactly one of {list(STATUSES)}")
        return None
    status = present[0]
    value = row[status]
    if status == "oracle":
        if value is not True or not where.startswith("property"):
            result.errors.append(f"{where}: `oracle = true` is for a property only")
        elif not context.oracle_names(row.get("name", "")):
            result.errors.append(f"{where}: tests/conformance/src/oracle.rs does not name {row.get('name')}")
    elif status == "tests":
        if not isinstance(value, list) or not value:
            result.errors.append(f"{where}: `tests` is a list of at least one test")
            return status
        for test in value:
            if not TEST_NAME.match(str(test)) or test not in context.tests:
                result.errors.append(f"{where}: no test {test}")
    elif not isinstance(value, str) or not value.strip():
        result.errors.append(f"{where}: `{status}` says why, in words")
    if status == "awaits":
        result.awaiting.append(f"{where}: {value}")
    result.counts[status] = result.counts.get(status, 0) + 1
    return status


@dataclass
class Context:
    """What the rows are checked against."""

    safeties: list[str]
    traces: dict[str, list[Trace]]
    executable: list[str]
    variants: list[tuple[str, str, str]]
    restrictions: set[str]
    oracle_text: str
    tests: set[str]

    def oracle_names(self, name: str) -> bool:
        """Whether the oracle reports the property broken somewhere, outside its comments."""
        return f'property: "{name}"' in without_comments(self.oracle_text)


def without_comments(source: str) -> str:
    """A Rust source without its line comments, which name what they speak of but check nothing."""
    return LINE_COMMENT.sub("", source)


def load_context(root: Path) -> Context:
    """The models, the oracle and the tests of the tree at `root`."""
    bus = (root / BUS_MODEL.relative_to(ROOT)).read_text(encoding="utf-8")
    keys = (root / KEYS_MODEL.relative_to(ROOT)).read_text(encoding="utf-8")
    traces = {name: read_traces((root / "models" / "bus" / name).read_text(encoding="utf-8")) for name in TRACE_FILES}
    return Context(
        safeties=SAFETY.findall(bus),
        traces=traces,
        executable=EXECUTABLE.findall(keys),
        variants=read_variants(keys),
        restrictions=set(RESTRICTION.findall(keys)),
        oracle_text=(root / ORACLE.relative_to(ROOT)).read_text(encoding="utf-8"),
        tests=defined_tests(root),
    )


def one_row_each(kind: str, keys: Iterable[Any], wanted: Iterable[Any], result: Result) -> None:
    """Every wanted key has exactly one row of `kind`, and no row names anything else."""
    rows = list(keys)
    wanted_set = set(wanted)
    for key in sorted(set(rows), key=str):
        if rows.count(key) > 1:
            result.errors.append(f"{kind} {key}: more than one row")
        if key not in wanted_set:
            result.errors.append(f"{kind} {key}: the model has none such")
    result.errors.extend(f"{kind} {key}: no row" for key in sorted(wanted_set - set(rows), key=str))


def check_table(table: dict[str, Any], context: Context) -> Result:
    """Check every row of the table against the models, the oracle and the tests."""
    result = Result()
    properties = table.get("property", [])
    one_row_each("property", (row.get("name") for row in properties), context.safeties, result)
    for row in properties:
        check_status(row, f"property {row.get('name')}", context, result)

    runs = table.get("run", [])
    wanted_runs = [(name, trace.number) for name, traces in context.traces.items() for trace in traces]
    one_row_each("run", ((row.get("file"), row.get("number")) for row in runs), wanted_runs, result)
    says = {(name, trace.number): trace.says for name, traces in context.traces.items() for trace in traces}
    for row in runs:
        key = (row.get("file"), row.get("number"))
        where = f"run {key[0]} {key[1]}"
        if key in says and row.get("says") != says[key]:
            result.errors.append(f"{where}: `says` is not the comment of the trace: {says[key]!r}")
        status = check_status(row, where, context, result)
        refused = row.get("refused_by")
        if key[0] == IMPOSSIBLE and status == "tests" and not (isinstance(refused, str) and refused.strip()):
            result.errors.append(f"{where}: an impossible run with tests says in `refused_by` how the core refuses it")
        if key[0] == REACHABLE and refused is not None:
            result.errors.append(f"{where}: a reachable run has no `refused_by`")
        narrowed = row.get("narrowed_by")
        if narrowed is not None and (key[0] != REACHABLE or status != "tests"):
            result.errors.append(f"{where}: only a reachable run with tests says `narrowed_by`")
        elif narrowed is not None and not (isinstance(narrowed, str) and narrowed.strip()):
            result.errors.append(f"{where}: `narrowed_by` says, in words, which part the core does not reach")

    keys_runs = table.get("keys_run", [])
    one_row_each("keys_run", (row.get("lemma") for row in keys_runs), context.executable, result)
    for row in keys_runs:
        check_status(row, f"keys_run {row.get('lemma')}", context, result)

    variants = table.get("keys_variant", [])
    listed = {(name, lemma): text for name, lemma, text in context.variants}
    one_row_each("keys_variant", ((row.get("name"), row.get("falsifies")) for row in variants), listed, result)
    for row in variants:
        key = (row.get("name"), row.get("falsifies"))
        where = f"keys_variant {key[0]} -> {key[1]}"
        if key in listed and row.get("says") != listed[key]:
            result.errors.append(f"{where}: `says` is not the description of the header: {listed[key]!r}")
        check_status(row, where, context, result)

    restricted = table.get("keys_restriction", [])
    names = [row.get("name") for row in restricted]
    one_row_each("keys_restriction", names, context.restrictions & set(names), result)
    for row in restricted:
        check_status(row, f"keys_restriction {row.get('name')}", context, result)
    return result


def reached_steps(table: dict[str, Any], context: Context) -> set[str]:
    """The steps of the bus model that a run reproduced or tried by a test takes."""
    steps: set[str] = set()
    for row in table.get("run", []):
        if "tests" not in row:
            continue
        for trace in context.traces.get(row.get("file", ""), []):
            if trace.number == row.get("number"):
                steps.update(trace.steps)
    return steps


def named_in_tests(element: str, sources: str) -> bool:
    """Whether the tests of a core name an element of the interface: a constant by its name, a
    function of the core by the method of the simulator that calls it, a member of a structure by
    the member read or set."""
    match = CORE_FUNCTION.match(element)
    if match and re.search(rf"\.{match.group(1)}\(", sources):
        return True
    member = STRUCTURE_MEMBER.match(element)
    if member and re.search(rf"(\.{member.group(1)}\b|\b{member.group(1)}:)", sources):
        return True
    return re.search(rf"\b{re.escape(element)}\b", sources) is not None


def rust_sources(*folders: Path) -> str:
    """The text of every Rust source in the folders, without comments."""
    paths = (path for folder in folders for path in sorted(folder.glob("*.rs")))
    return "\n".join(without_comments(path.read_text(encoding="utf-8")) for path in paths)


def named(element: str, sources: str, loop_sources: str) -> bool:
    """Whether the tests name an element, or, for an element of the loop of the application that
    the simulator runs under every test, the simulator does; an element no test can reach counts
    with its reason."""
    if named_in_tests(element, sources) or element in OUTSIDE_TESTS:
        return True
    return element in APPLICATION_LOOP and named_in_tests(element, loop_sources)


def coverage(table: dict[str, Any], context: Context, root: Path) -> list[str]:
    """The steps of the bus model no test reaches, and the rows of the traceability of the
    interface with an element that the tests do not name."""
    lines = []
    reached = reached_steps(table, context)
    trace_text = (root / API_TRACE.relative_to(ROOT)).read_text(encoding="utf-8")
    api_trace = tomllib.loads(trace_text)
    steps = [row["step"] for row in api_trace.get("bus_step", [])]
    lines.extend(f"bus step not reached by a test: {step}" for step in steps if step not in reached)
    sources = rust_sources(root / "tests" / "conformance" / "tests", root / "tests" / "conformance" / "src")
    loop_sources = rust_sources(root / "tests" / "simulator" / "src")
    for kind, rows in api_trace.items():
        for row in rows:
            elements = row.get("elements", [])
            if elements and not all(named(element, sources, loop_sources) for element in elements):
                label = row.get("step") or row.get("rule") or row.get("kind") or row.get("phrase") or row
                lines.append(f"{kind} not named by a test: {label}")
    return lines


def main(argv: list[str] | None = None) -> int:
    """Check the table; with --coverage also list what no test reaches."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--coverage", action="store_true", help="list what no test reaches")
    arguments = parser.parse_args(argv)
    table = tomllib.loads(TABLE.read_text(encoding="utf-8"))
    context = load_context(ROOT)
    result = check_table(table, context)
    for line in result.awaiting:
        print(f"awaits: {line}")
    counts = ", ".join(f"{status} {result.counts.get(status, 0)}" for status in STATUSES)
    print(f"rows by status: {counts}")
    if arguments.coverage:
        for line in coverage(table, context, ROOT):
            print(line)
    for error in result.errors:
        print(f"error: {error}", file=sys.stderr)
    return 1 if result.errors else 0


if __name__ == "__main__":
    sys.exit(main())

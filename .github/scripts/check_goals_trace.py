#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks the table that ties every sentence of the goals to the properties of the models.

models/goals-trace.toml has one row for each sentence of docs/spec/goals.md, split into sentences
as check_api.py splits them. A row names the section of the sentence, a phrase of it, a status and
the properties of the models that bear on it. The program checks that:

  * every section a row names is a heading of the goals, and the goals split into the same
    sentences section by section as in one piece;
  * the phrase of every row is in exactly one sentence of its section, and every sentence has
    exactly one row: a sentence that changes leaves its row behind, and the check fails;
  * every status is one of proven, wider, outside, text and open; a proven row names at least one
    property, and a wider or outside row says in its note what is wider or where the sentence is
    met;
  * every property a row names is a `safety` of models/bus/bus.pyv or a lemma of
    models/keys/keys.spthy, and no name is both: check_bus.sh proves every `safety` line and
    check_keys.sh every lemma, so a property named here is one a check proves;
  * every property of the models is named by a row, except the inductive invariants of the bus
    model (`aux_`) and the runs the keys prover must build (`executable_`, `exception_`): a property
    that bears on no sentence of the goals is seen;
  * models/README.md states how many sentences are open, out of how many.

An open row is allowed: the program prints every one, and their number, on every run. That a
property says what its sentence says is a judgment the program cannot make; it keeps each such
judgment in one place, and makes it stale when the sentence changes.

  check_goals_trace.py    check the table and print the open rows
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_api import goal_sentences, normalize_space

ROOT = Path(__file__).resolve().parents[2]
GOALS = ROOT / "docs" / "spec" / "goals.md"
TRACE = ROOT / "models" / "goals-trace.toml"
BUS = ROOT / "models" / "bus" / "bus.pyv"
KEYS = ROOT / "models" / "keys" / "keys.spthy"
README = ROOT / "models" / "README.md"

STATUSES = ("proven", "wider", "outside", "text", "open")
NEEDS_NOTE = ("wider", "outside")
README_COUNT = re.compile(r"(\d+) of the (\d+) sentences of the goals are open")


def sections(goals: str) -> list[tuple[str, list[str]]]:
    """The sentences of each section of the goals, under the text of its heading."""
    parts: list[tuple[str, list[str]]] = []
    name, lines = "", []
    for line in goals.splitlines():
        heading = re.match(r"^#+ (.+)$", line)
        if heading:
            parts.append((name, goal_sentences("\n".join(lines))))
            name, lines = normalize_space(heading.group(1)), []
        else:
            lines.append(line)
    parts.append((name, goal_sentences("\n".join(lines))))
    return [(name, found) for name, found in parts if found]


def bus_properties(bus: str) -> list[str]:
    return re.findall(r"^safety \[([a-z_0-9]+)\]", bus, re.MULTILINE)


def keys_properties(keys: str) -> list[str]:
    return list(dict.fromkeys(re.findall(r"^lemma ([a-z_0-9]+)", keys, re.MULTILINE)))


def needs_row(name: str) -> bool:
    return not name.startswith(("aux_", "executable_", "exception_"))


def check(goals: str, trace: dict[str, Any], bus: str, keys: str, readme: str) -> tuple[list[str], list[str]]:
    """The errors of the table, and the open rows, each as a line to print."""
    errors: list[str] = []
    unknown = set(trace) - {"sentence"}
    errors.extend(f"goals-trace.toml: unknown kind of row [[{kind}]]" for kind in sorted(unknown))
    parts = sections(goals)
    whole = goal_sentences(goals)
    if [sentence for _name, found in parts for sentence in found] != whole:
        errors.append("goals.md: the sentences of its sections are not the sentences of the whole")
    by_section = dict(parts)
    bus_names, keys_names = bus_properties(bus), keys_properties(keys)
    both = sorted(set(bus_names) & set(keys_names))
    errors.extend(f"{name} is both a safety of bus.pyv and a lemma of keys.spthy" for name in both)
    known = set(bus_names) | set(keys_names)
    rows: dict[tuple[str, int], int] = {}
    named: set[str] = set()
    open_rows: list[str] = []
    for number, row in enumerate(trace.get("sentence", []), 1):
        where = f"goals-trace.toml row {number}"
        section = normalize_space(row.get("section", ""))
        phrase = normalize_space(row.get("phrase", ""))
        status = row.get("status", "")
        properties = row.get("properties", [])
        note = normalize_space(row.get("note", ""))
        extra = set(row) - {"section", "phrase", "status", "properties", "note"}
        errors.extend(f"{where}: unknown field {name}" for name in sorted(extra))
        if section not in by_section:
            errors.append(f"{where}: goals.md has no section with sentences named {section!r}")
            continue
        hits = [index for index, sentence in enumerate(by_section[section]) if phrase and phrase in sentence]
        if not hits:
            errors.append(f"{where}: no sentence of {section!r} says: {phrase}")
        elif len(hits) > 1:
            errors.append(f"{where}: {len(hits)} sentences of {section!r} say: {phrase}")
        else:
            key = (section, hits[0])
            if key in rows:
                errors.append(f"{where}: the sentence of row {rows[key]} has a second row")
            rows[key] = number
        if status not in STATUSES:
            errors.append(f"{where}: the status {status!r} is none of {', '.join(STATUSES)}")
        if status == "proven" and not properties:
            errors.append(f"{where}: a proven sentence names no property")
        if status in NEEDS_NOTE and not note:
            what = "wider" if status == "wider" else "outside and where"
            errors.append(f"{where}: a {status} sentence says in no note what is {what}")
        for name in properties:
            if name not in known:
                errors.append(f"{where}: {name} is no safety of bus.pyv and no lemma of keys.spthy")
            named.add(name)
        if status == "open":
            open_rows.append(f"open: {section}: {phrase}" + (f" ({note})" if note else ""))
    for section, found in parts:
        for index, sentence in enumerate(found):
            if (section, index) not in rows:
                errors.append(f"goals-trace.toml: no row for the sentence of {section!r}: {sentence}")
    for name in bus_names + keys_names:
        if needs_row(name) and name not in named:
            errors.append(f"goals-trace.toml: the property {name} is named by no row")
    stated = README_COUNT.search(normalize_space(readme))
    want = (len(open_rows), len(whole))
    if not stated or (int(stated.group(1)), int(stated.group(2))) != want:
        errors.append(f'models/README.md: it must say "{want[0]} of the {want[1]} sentences of the goals are open"')
    return errors, open_rows


def main() -> int:
    with TRACE.open("rb") as handle:
        trace = tomllib.load(handle)
    errors, open_rows = check(
        GOALS.read_text(encoding="utf-8"),
        trace,
        BUS.read_text(encoding="utf-8"),
        KEYS.read_text(encoding="utf-8"),
        README.read_text(encoding="utf-8"),
    )
    for line in open_rows:
        print(line)
    print(f"goals-trace: {len(open_rows)} open of {len(goal_sentences(GOALS.read_text(encoding='utf-8')))} sentences")
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

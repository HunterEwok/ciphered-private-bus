#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks that the code of every model in models/ is the code its last whole check passed on.

models/proofs.toml has one record for each model: the SHA-256 of its code, the tools that checked it
and what they proved, all taken from the output of the checks of the model, which end with ALL PASS.
The code of a model is its text without comments, trailing spaces and blank lines, as the script of
its checks hashes and prints it, so that a change of a comment needs no new record.

The program checks that:

  * every folder of models/ has a record, and every record a folder;
  * the hash of each record is that of the model as it is now: a changed model must pass its checks
    again, and the output gives the new record;
  * the file is written as this program writes it.

The record does not show that the checks ran. It shows a change of a model that was made without them.

  check_proof_records.py                        check the records
  check_proof_records.py --record MODEL OUTPUT  write the record of a model from the output of its
                                                checks, a file that holds their lines
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from functools import reduce
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
RECORDS = Path("models") / "proofs.toml"
HEADER = """\
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# The last whole check of each model in models/, taken from its output, which ends with ALL PASS.
# code_sha256 is the hash of the code of the model without comments and blank lines, as its script
# prints it. A change of the code needs the checks again and a new record:
#   python3 .github/scripts/check_proof_records.py --record MODEL OUTPUT
"""

# The time that a script, or the service that ran it, writes before a line.
TIME_RE = re.compile(r"^(?:\d{4}-\d\d-\d\dT[\d:.]+Z )?(?:\d\d:\d\d:\d\d )?")
PASSED = "ALL PASS"
# The last lines of a check that failed, that was stopped, or that made only a part of the checks.
NOT_PASSED_RE = re.compile(r"^(?:FAIL |SOME FAILED|PART PASS|STOPPED|stopped by the user|ANSWERED ALL PASS)")
HASH = r"(?P<hash>[0-9a-f]{64})"

HASH_COMMENT_RE = re.compile(r"#.*")
ML_COMMENT_RE = re.compile(r"\(\*.*?\*\)", re.DOTALL)
C_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
C_LINE_COMMENT_RE = re.compile(r"//[^\n]*")

# The two flags of keys.spthy that leave rules out of a search: the model is hashed with both off, as
# models/keys/check_keys.sh does.
KEYS_SEARCH_FLAGS = ("NO_PIPE_END", "NO_GROUP_COPY")
NOT_SEARCH_FLAGS = tuple(f" & not {flag}" for flag in KEYS_SEARCH_FLAGS)


class RecordError(Exception):
    """An output from which no record can be made."""


def code_lines(text: str) -> str:
    """The lines of `text` that hold more than blanks, without the blanks at their ends."""
    lines = (line.rstrip() for line in text.split("\n"))
    return "".join(f"{line}\n" for line in lines if line)


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def code_with_hash_comments(path: Path) -> str:
    """The code of a model whose comments begin with `#`: that of the bus, in mypyvy and in Ivy."""
    return code_lines(HASH_COMMENT_RE.sub("", read(path)))


def bus_code(folder: Path) -> str:
    return code_with_hash_comments(folder / "bus.pyv")


def bus_ivy_code(folder: Path) -> str:
    return code_with_hash_comments(folder / "bus.ivy")


def without_search_flags(text: str) -> str:
    """The text of keys.spthy as the preprocessor leaves it with the flags of the searches off."""
    kept: list[str] = []
    off = {f"#ifdef {flag}" for flag in KEYS_SEARCH_FLAGS}
    on = {f"#ifdef not {flag}" for flag in KEYS_SEARCH_FLAGS}
    inside, skipping = False, False
    for line in text.split("\n"):
        if inside and line == "#endif":
            inside, skipping = False, False
        elif skipping:
            skipping = line != "#else"
        elif line in off:
            inside, skipping = True, True
        elif line in on:
            inside = True
        elif line.startswith("#ifdef "):
            kept.append(reduce(str.removesuffix, NOT_SEARCH_FLAGS, line))
        else:
            kept.append(line)
    return "\n".join(kept)


def keys_code(folder: Path) -> str:
    text = without_search_flags(read(folder / "keys.spthy"))
    return code_lines(C_LINE_COMMENT_RE.sub("", C_BLOCK_COMMENT_RE.sub("", text)))


def keys_proverif_code(folder: Path) -> str:
    """The code of every part of the model, each after a line with the name of its file."""
    files = [folder / "primitives.pvl", *sorted(folder.glob("*.pv"))]
    return "".join(f"file {path.name}\n{code_lines(ML_COMMENT_RE.sub('', read(path)))}" for path in files)


# A line of an output and what the record says of it, with the groups of the pattern put in.
Fact = tuple[str, str]


@dataclass(frozen=True)
class Model:
    """A model, and the lines of the output of its checks that go into its record. An output without
    one of the lines is refused."""

    checks: str  # the command that runs the checks, in the folder of the model
    code: Callable[[Path], str]
    hash_line: str
    tools: tuple[Fact, ...]
    proved: tuple[Fact, ...]


MODELS = {
    "bus": Model(
        checks="sh check_bus.sh",
        code=bus_code,
        hash_line=rf"model {HASH}  bus\.pyv without comments",
        tools=(
            (r"tool  mypyvy ([0-9a-f]+), Z3 [\d.]+", r"mypyvy, commit \1"),
            (r"tool  mypyvy [0-9a-f]+, Z3 ([\d.]+)", r"Z3 \1"),
            (r"PASS proof of the whole model, second solver \(CVC4 version ([\d.]+)\): .*", r"CVC4 \1"),
        ),
        proved=(
            (r"PASS proof of the whole model: (\d+ obligations), the initial state and (\d+ steps) .*", r"\1, \2"),
            (r"checks: (\d+) \(the steps of the proof once\), the initial state and the control", r"\1 checks"),
            (r"result by both solvers, each by itself: the same answer on every question", "both solvers agree"),
        ),
    ),
    "bus-ivy": Model(
        checks="python3 check_bus_ivy.py",
        code=bus_ivy_code,
        hash_line=rf"model code sha256 {HASH}",
        tools=((r"Ivy \(ms-ivy\) ([\d.]+)", r"Ivy \1"), (r"(Z3 [\d.]+)", r"\1")),
        proved=(
            (r"(\d+ conditions), at the start and after (\d+ steps); (\d+ assertions); \d+ checks", r"\1, \2, \3"),
            (r"passed (\d+), failed 0, expected \1", r"\1 checks"),
        ),
    ),
    "keys": Model(
        checks="sh check_keys.sh",
        code=keys_code,
        hash_line=rf"model {HASH}  keys\.spthy with \w+ and \w+ off, comments left out",
        tools=(
            (r"tool  tamarin-prover ([\d.]+), jobs \d+", r"Tamarin prover \1"),
            (r"tool  ([0-9a-f]{64})  .*/maude", r"Maude, program with the SHA-256 \1"),
        ),
        proved=(
            (r"checks: (\d+ lemmas) \(.*\), (\d+ breakages), (\d+ variants that keep a lemma), .*", r"\1, \2, \3"),
        ),
    ),
    "keys-proverif": Model(
        checks="bash check_keys_proverif.sh",
        code=keys_proverif_code,
        hash_line=rf"model code sha256: {HASH}",
        tools=((r"tool: Proverif (\d+\.\d+)\..*", r"ProVerif \1"),),
        proved=(
            (r"kind property: (\d+) checks, \1 PASS, 0 FAIL, .*", r"\1 properties"),
            (r"kind run: (\d+) checks, \1 PASS, 0 FAIL, .*", r"\1 runs"),
            (r"kind breakage: (\d+) checks, \1 PASS, 0 FAIL, .*", r"\1 breakages"),
        ),
    ),
}

Record = dict[str, Any]


def model_hash(root: Path, name: str) -> str:
    return sha256(MODELS[name].code(root / "models" / name))


def facts_of(lines: list[str], facts: tuple[Fact, ...]) -> list[str]:
    """What the record says of each line; the output must have every one of them."""
    said: list[str] = []
    for pattern, words in facts:
        found = next((match for line in lines if (match := re.fullmatch(pattern, line))), None)
        if found is None:
            raise RecordError(f"the output has no line like: {pattern}")
        said.append(found.expand(words))
    return said


def record_of(name: str, output: str, code_sha256: str) -> Record:
    """The record of a model from the output of its checks, which must be of this code and pass."""
    model = MODELS[name]
    lines = [TIME_RE.sub("", line).rstrip() for line in output.splitlines()]
    hashed = [
        (index, match["hash"]) for index, line in enumerate(lines) if (match := re.fullmatch(model.hash_line, line))
    ]
    if not hashed:
        raise RecordError("the output does not name the hash of the model")
    begin, checked = hashed[0]
    if checked != code_sha256:
        raise RecordError(f"the output is of another model: its hash is {checked}, that of the model is {code_sha256}")
    if PASSED not in lines[begin:]:
        raise RecordError(f"the output does not end with {PASSED}")
    end = lines.index(PASSED, begin)
    refused = next((line for line in lines[begin:end] if NOT_PASSED_RE.match(line)), None)
    if refused is not None:
        raise RecordError(f"a check did not pass: {refused}")
    return {
        "checks": model.checks,
        "code_sha256": code_sha256,
        "tools": facts_of(lines[:end], model.tools),
        "proved": facts_of(lines[begin:end], model.proved),
    }


def written(value: str | list[str]) -> str:
    """A value in TOML: a string, or a list with an entry on each line."""
    if isinstance(value, str):
        return f'"{value}"'
    return "[\n" + "".join(f'  "{entry}",\n' for entry in value) + "]"


def file_of(records: dict[str, Record]) -> str:
    """The text of the file of records."""
    parts = [HEADER]
    for name in sorted(records):
        fields = "".join(f"{field} = {written(value)}\n" for field, value in records[name].items())
        parts.append(f"\n[{name}]\n{fields}")
    return "".join(parts)


def model_folders(root: Path) -> list[str]:
    return sorted(path.name for path in (root / "models").iterdir() if path.is_dir() and path.name[0] not in "._")


def record_errors(root: Path, name: str, record: Record) -> list[str]:
    """Why the record is not one of the model as it is now."""
    if set(record) != {"checks", "code_sha256", "tools", "proved"}:
        return [f"[{name}]: a record has the fields checks, code_sha256, tools and proved, and no other"]
    now = model_hash(root, name)
    if record["code_sha256"] == now:
        return []
    changed = f"""[{name}]: the code of the model changed after its last whole check.
  hash in the record: {record["code_sha256"]}
  hash of the model:  {now}
  Run `{MODELS[name].checks}` in models/{name} and, when it ends with {PASSED}, write the record:
  python3 .github/scripts/check_proof_records.py --record {name} OUTPUT"""
    return [changed]


def errors_of(root: Path) -> list[str]:
    """Every error of the file of records."""
    path = root / RECORDS
    if not path.is_file():
        return [f"{RECORDS} is missing"]
    text = read(path)
    records = tomllib.loads(text)
    folders = model_folders(root)
    errors = [f"models/{name} has no record" for name in folders if name not in records]
    errors += [f"[{name}]: there is no such model in models/" for name in records if name not in folders]
    errors += [f"models/{name}: this program does not know how to hash it" for name in folders if name not in MODELS]
    if errors:
        return errors
    for name, record in records.items():
        errors += record_errors(root, name, record)
    if not errors and text != file_of(records):
        errors.append(f"{RECORDS} is not as this program writes it: write a record with --record, not by hand")
    return errors


def write_record(root: Path, name: str, output: Path) -> None:
    path = root / RECORDS
    records = tomllib.loads(read(path)) if path.is_file() else {}
    records[name] = record_of(name, read(output), model_hash(root, name))
    path.write_text(file_of(records), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", maxsplit=1)[0])
    parser.add_argument("--record", nargs=2, metavar=("MODEL", "OUTPUT"), help="write the record of a model")
    arguments = parser.parse_args()
    if arguments.record:
        name, output = arguments.record
        if name not in MODELS:
            parser.error(f"no model {name}; the models are {', '.join(MODELS)}")
        try:
            write_record(ROOT, name, Path(output))
        except RecordError as error:
            print(f"error: no record of {name} is written: {error}", file=sys.stderr)
            return 1
        print(f"{RECORDS}: the record of {name} is written")
        return 0
    errors = errors_of(ROOT)
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    if errors:
        return 1
    print(f"proof records: {len(MODELS)} models, each with the code its last whole check passed on")
    return 0


if __name__ == "__main__":
    sys.exit(main())

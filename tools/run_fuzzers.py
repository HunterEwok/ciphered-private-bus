#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Runs the fuzz targets of tools/fuzz side by side and says what they reached and what they found.

    python3 tools/run_fuzzers.py SECONDS FOLDER [--summary FILE]

SECONDS is how long each target runs. FOLDER keeps, for each target:

  FOLDER/corpus/TARGET    the inputs that reached new code, for the next run to go on from
  FOLDER/seeds/TARGET     the inputs made of vectors/ and of the test data, written anew at each run
  FOLDER/findings/TARGET  the inputs at which the target failed; a target ends at the first one

After the run each corpus keeps only the inputs it needs to reach the same code. With --summary the table
is added to FILE as well, such as the summary of a job of GitHub Actions. The exit status is 0 if no target
failed, and 1 if one did.

It needs cargo-fuzz and the nightly toolchain that CPB_FUZZ_TOOLCHAIN names, "nightly" without it.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FUZZ_FOLDER = ROOT / "tools" / "fuzz"
VECTORS = ROOT / "vectors" / "format"
RECORDS_OF_A_GROUP = ROOT / "crates" / "cpb-ffi" / "testdata" / "group-of-four.bin"
TOOLCHAIN_VARIABLE = "CPB_FUZZ_TOOLCHAIN"

MESSAGES = "messages"
PACKET_CONTENTS = "packet_contents"
RECORDS = "records"
TARGETS = (MESSAGES, PACKET_CONTENTS, RECORDS)
# How a vector says it is read, and the target that reads such bytes.
TARGET_OF_VECTOR = {"message": MESSAGES, "packet_content": PACKET_CONTENTS}

# An entry of the file with the records of a group, as crates/cpb/src/device/unit_interface_group.rs writes
# it: the device, what the entry is, the kind and the index of the record, its length, then its bytes.
ENTRY_KIND_AT = 1
ENTRY_LENGTH_AT = 8
ENTRY_BYTES_AT = 12
RECORD_ENTRY = 1

# Records of any cipher suite made of vectors: the kind and the form of the record, the suite, then a
# structure or a message of this type (crates/cpb/src/device/group.rs, host.rs).
RECORD_KINDS = {"Group": 3, "FullGroupState": 13, "GroupStateCertificate": 15}
RECORD_FORM = 1
NUMBER_BYTES = 2

# An input that takes longer than this, or more memory than libFuzzer allows, is a finding.
SECONDS_FOR_ONE_INPUT = 25
REACHED = re.compile(r"\bcov: (?P<edges>\d+)")
TRIED = re.compile(r"^stat::number_of_executed_units:\s+(?P<inputs>\d+)$", re.MULTILINE)
LINES_SHOWN = 60
HOST_LINE = "host: "


@dataclass(frozen=True)
class Result:
    """What a run of one target gave."""

    target: str
    status: int
    inputs: int
    edges_before: int
    edges_after: int
    findings: list[Path]
    output: str

    @property
    def failed(self) -> bool:
        return self.status != 0


def seeds_of_vectors(vectors: dict[str, object], place: int) -> Iterator[tuple[str, bytes]]:
    """The seeds that the vectors of one cipher suite give, each with its target. The first byte of a message
    and of a content names the suite by its place among the registered ones (tools/fuzz/src/lib.rs)."""
    suite = int(vectors["cipher_suite"], base=0)
    for vector in vectors["vectors"]:
        # The bytes of the few longest packets are not written out in the file, so they are no seeds.
        if "then_repeated" in vector:
            continue
        bytes_read = bytes.fromhex(vector["bytes"])
        target = TARGET_OF_VECTOR.get(vector["read_as"])
        if target:
            yield target, bytes([place]) + bytes_read
        kind = RECORD_KINDS.get(vector["type"])
        if kind:
            header = b"".join(number.to_bytes(NUMBER_BYTES) for number in (kind, RECORD_FORM, suite))
            yield RECORDS, header + bytes_read


def records_of_a_group(entries: bytes) -> Iterator[bytes]:
    """The records in the file of a group that the tests of the C interface keep."""
    while entries:
        end = ENTRY_BYTES_AT + int.from_bytes(entries[ENTRY_LENGTH_AT:ENTRY_BYTES_AT])
        if entries[ENTRY_KIND_AT] == RECORD_ENTRY:
            yield entries[ENTRY_BYTES_AT:end]
        entries = entries[end:]


def seeds() -> dict[str, set[bytes]]:
    """The seeds of each target."""
    found: dict[str, set[bytes]] = {target: set() for target in TARGETS}
    for place, path in enumerate(sorted(VECTORS.glob("*.json"))):
        for target, seed in seeds_of_vectors(json.loads(path.read_text()), place):
            found[target].add(seed)
    found[RECORDS].update(records_of_a_group(RECORDS_OF_A_GROUP.read_bytes()))
    return found


def write_seeds(folder: Path) -> None:
    """Writes the seeds of each target into its folder, in place of those of an earlier run."""
    for target, found in seeds().items():
        shutil.rmtree(folder / target, ignore_errors=True)
        (folder / target).mkdir(parents=True)
        for number, seed in enumerate(sorted(found)):
            (folder / target / f"seed-{number}").write_bytes(seed)


def toolchain() -> str:
    return "+" + os.environ.get(TOOLCHAIN_VARIABLE, "nightly")


@cache
def host() -> str:
    """The target of this machine. The published cargo-fuzz would build for its own target, that of musl."""
    said = subprocess.run(["rustc", toolchain(), "-vV"], capture_output=True, text=True, check=True).stdout
    return next(line.removeprefix(HOST_LINE) for line in said.splitlines() if line.startswith(HOST_LINE))


def cargo_fuzz(command: str, *arguments: str) -> list[str]:
    return ["cargo", toolchain(), "fuzz", command, "--fuzz-dir", str(FUZZ_FOLDER), "--target", host(), *arguments]


def result_of(target: str, status: int, output: str, findings: Sequence[Path]) -> Result:
    """Reads what libFuzzer printed of a run."""
    edges = [int(found["edges"]) for found in REACHED.finditer(output)]
    tried = TRIED.search(output)
    return Result(
        target=target,
        status=status,
        inputs=int(tried["inputs"]) if tried else 0,
        edges_before=edges[0] if edges else 0,
        edges_after=edges[-1] if edges else 0,
        findings=sorted(findings),
        output=output,
    )


def run(target: str, seconds: int, folder: Path) -> Result:
    """Runs one target and leaves in its corpus only the inputs that reach something the others do not."""
    corpus, findings = folder / "corpus" / target, folder / "findings" / target
    corpus.mkdir(parents=True, exist_ok=True)
    findings.mkdir(parents=True, exist_ok=True)
    earlier = set(findings.iterdir())
    options = [
        f"-max_total_time={seconds}",
        f"-timeout={SECONDS_FOR_ONE_INPUT}",
        f"-artifact_prefix={findings}{os.sep}",
        "-print_final_stats=1",
    ]
    command = cargo_fuzz("run", target, str(corpus), str(folder / "seeds" / target), "--", *options)
    ran = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
    found = result_of(target, ran.returncode, ran.stdout.decode(errors="replace"), set(findings.iterdir()) - earlier)
    if not found.failed:
        subprocess.run(cargo_fuzz("cmin", target, str(corpus)), cwd=ROOT, capture_output=True, check=True)
    return found


def summary(results: Sequence[Result]) -> str:
    """The table of the run in Markdown, and how to repeat each failure."""
    lines = [
        "Fuzz targets of `tools/fuzz`:",
        "",
        "| Target | Inputs tried | Edges reached before | after | Result |",
        "| --- | ---: | ---: | ---: | --- |",
    ]
    for result in results:
        word = "**failed**" if result.failed else "no failure"
        numbers = f"{result.inputs} | {result.edges_before} | {result.edges_after}"
        lines.append(f"| `{result.target}` | {numbers} | {word} |")
    for result in results:
        for finding in result.findings:
            repeat = f"cargo +nightly fuzz run --fuzz-dir tools/fuzz {result.target} {finding.name}"
            lines += ["", f"`{result.target}` failed on `{finding.name}`. To repeat it:", "", f"    {repeat}"]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="run_fuzzers.py")
    parser.add_argument("seconds", type=int)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--summary", type=Path)
    arguments = parser.parse_args(argv)
    folder = arguments.folder.resolve()
    write_seeds(folder / "seeds")
    if subprocess.run(cargo_fuzz("build"), cwd=ROOT, check=False).returncode:
        return 1
    with ThreadPoolExecutor(max_workers=len(TARGETS)) as pool:
        results = list(pool.map(lambda target: run(target, arguments.seconds, folder), TARGETS))
    for result in results:
        if result.failed:
            print("\n".join(result.output.splitlines()[-LINES_SHOWN:]))
    text = summary(results)
    print(text)
    if arguments.summary:
        with arguments.summary.open("a") as file:
            file.write(text)
    return int(any(result.failed for result in results))


if __name__ == "__main__":
    sys.exit(main())

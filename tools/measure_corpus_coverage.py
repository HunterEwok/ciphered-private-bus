#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Counts the lines of the library that the kept inputs of the fuzz targets reach.

    python3 tools/measure_corpus_coverage.py CORPUS FOLDER [--suite-lines FILE]

CORPUS holds a folder of inputs for each target of tools/fuzz, as tools/run_fuzzers.py and
tools/run_random_tests.py keep them; a target without inputs is left out. FOLDER receives TARGET.info for each target,
in the lcov format, and not-reached.txt, the lines that no target reaches. With --suite-lines, a report of the
same commit such as the lines.info of .github/scripts/measure_suite_coverage.sh, it also says what the suite reaches
and what both reach together, and not-reached.txt has the lines that neither reaches.

It needs cargo-fuzz and the nightly toolchain that CPB_FUZZ_TOOLCHAIN names, "nightly" without it, with the component
llvm-tools. The exit status is 0, or 1 if a target fails on one of its inputs or does not build.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

import random_findings
import run_fuzzers
from reached_lines import ReachedLines


def tool(name: str) -> str:
    """The path of a tool of the component llvm-tools."""
    command = ["rustc", run_fuzzers.toolchain(), "--print", "sysroot"]
    sysroot = subprocess.run(command, capture_output=True, text=True, check=True).stdout.strip()
    return str(Path(sysroot) / "lib" / "rustlib" / run_fuzzers.host() / "bin" / name)


def lines_of_target(target: str, corpus: Path, folder: Path) -> ReachedLines | None:
    """Runs a target on its inputs and reads which lines ran; none if it did not come to its end."""
    built = folder / "target"
    command = run_fuzzers.cargo_fuzz("coverage", "--target-dir", str(built), target, str(corpus / target))
    with (folder / f"{target}.txt").open("w") as output:
        status = subprocess.run(command, cwd=run_fuzzers.ROOT, stdout=output, stderr=output, check=False).returncode
    if status:
        print(f"{target}: no result, exit status {status}, see {folder / target}.txt")
        return None
    kept = run_fuzzers.FUZZ_FOLDER / "coverage" / target
    program = built / run_fuzzers.host() / "release" / target
    command = [tool("llvm-cov"), "export", str(program), f"--instr-profile={kept / 'coverage.profdata'}"]
    said = subprocess.run([*command, "--format=lcov", "--skip-functions"], capture_output=True, text=True, check=True)
    shutil.rmtree(kept)
    (folder / f"{target}.info").write_text(said.stdout)
    return ReachedLines.read(said.stdout)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="measure_corpus_coverage.py")
    parser.add_argument("corpus", type=Path)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--suite-lines", type=Path)
    arguments = parser.parse_args(argv)
    corpus, folder = arguments.corpus.resolve(), arguments.folder.resolve()
    suite = ReachedLines.read(arguments.suite_lines.read_text()) if arguments.suite_lines else None
    folder.mkdir(parents=True, exist_ok=True)
    targets = [target for target in run_fuzzers.TARGETS if any((corpus / target).glob("*"))]
    found = {target: lines_of_target(target, corpus, folder) for target in targets}
    together = ReachedLines({})
    shares = {}
    for target, lines in found.items():
        if lines:
            print(f"{target}: {lines.said()}")
            together = together.together_with(lines)
    print(f"all targets: {together.said()}")
    shares["targets"] = together.share()
    if suite:
        together = together.together_with(suite)
        print(f"the suite: {suite.said()}")
        print(f"the targets and the suite: {together.said()}")
        shares |= {"suite": suite.share(), "both": together.share()}
    random_findings.write_result(folder, shares)
    (folder / "not-reached.txt").write_text("".join(f"{line}\n" for line in together.not_reached()))
    return 1 if None in found.values() else 0


if __name__ == "__main__":
    sys.exit(main())

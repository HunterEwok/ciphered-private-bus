#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Says which parts of .github/workflows/ci.yml have to run, and whether a run of it passed.

  ci_parts.py changed BASE HEAD   prints NAME=true or NAME=false for each part of .github/changes.toml:
                                  whether a file of the part changed in HEAD since it left BASE
  ci_parts.py result              reads the variable NEEDS, the context `needs` of the last job in JSON,
                                  and fails unless every job passed

A part of .github/changes.toml may be left out, but only if the job `changes` passed and said that it did not
change. Any other job that was skipped, cancelled or failed fails the run.

When BASE is not known, as for the first push of a branch, every part counts as changed.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
PARTS = Path(".github") / "changes.toml"
# The job of ci.yml that runs `ci_parts.py changed`.
CHANGES_JOB = "changes"
EVENT_VARIABLE = "GITHUB_EVENT_NAME"
PULL_REQUEST = "pull_request"
NEEDS_VARIABLE = "NEEDS"
# What `needs.<job_id>.result` may be, and the text of an output.
PASSED = "success"
SKIPPED = "skipped"
CHANGED = "true"
UNCHANGED = "false"
EXIT_USAGE = 2


def parts() -> dict[str, dict[str, Any]]:
    """The parts of .github/changes.toml by name."""
    return tomllib.loads((ROOT / PARTS).read_text(encoding="utf-8"))["part"]


def is_known(commit: str) -> bool:
    """Whether the repository has the commit. GitHub gives a commit of zeros for a branch that is new."""
    command = ["git", "cat-file", "-e", f"{commit}^{{commit}}"]
    return not subprocess.run(command, cwd=ROOT, stderr=subprocess.DEVNULL, check=False).returncode


def changed_files(base: str, head: str) -> list[str] | None:
    """The files that differ between HEAD and the commit where it left BASE; none if BASE is not known."""
    if not is_known(base):
        return None
    # Both names of a file that was moved count, and a name comes as it is, without quotes.
    command = ["git", "diff", "--name-only", "--no-renames", "-z", f"{base}...{head}"]
    listed = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, text=True, check=True)
    return [name for name in listed.stdout.split("\0") if name]


def is_within(name: str, path: str) -> bool:
    return name.startswith(path) if path.endswith("/") else name == path


def has_changed(part: Mapping[str, Any], files: Iterable[str] | None, event: str) -> bool:
    """Whether a part has to run."""
    if part.get("only_in_a_pull_request") and event != PULL_REQUEST:
        return False
    if files is None:
        return True
    return any(is_within(name, path) for name in files for path in part["paths"])


def failures(needs: Mapping[str, Mapping[str, Any]], optional: Iterable[str]) -> list[str]:
    """A line for each job that keeps the run from passing."""
    said = needs.get(CHANGES_JOB, {}).get("outputs", {})
    left_out = {name for name in optional if said.get(name) == UNCHANGED}
    found = []
    for name, job in sorted(needs.items()):
        outcome = job["result"]
        if outcome == PASSED or (outcome == SKIPPED and name in left_out):
            continue
        found.append(f"{name}: {outcome}")
    return found


def print_changed(base: str, head: str) -> int:
    files = changed_files(base, head)
    event = os.environ.get(EVENT_VARIABLE, "")
    for name, part in parts().items():
        print(f"{name}={CHANGED if has_changed(part, files, event) else UNCHANGED}")
    return 0


def print_result() -> int:
    needs = json.loads(os.environ[NEEDS_VARIABLE])
    found = failures(needs, parts())
    if not needs:
        found.append("the last job waits for no other")
    for line in found:
        print(f"::error::{line}")
    if not found:
        print(f"All {len(needs)} parts passed or had nothing to check.")
    return int(bool(found))


def main(argv: list[str]) -> int:
    match argv:
        case ["changed", base, head]:
            return print_changed(base, head)
        case ["result"]:
            return print_result()
    print(__doc__, file=sys.stderr)
    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

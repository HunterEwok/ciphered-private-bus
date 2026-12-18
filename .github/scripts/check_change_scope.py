#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks that no change touches both the implementation and the tests that check it.

The implementation of the bus (crates/) is checked by a conformance suite written apart from it:
tests, test tools and test vectors (tests/, tools/, vectors/). A test that changes together with
the code it checks can be bent to the code, so a change to one of them never travels with a change
to the other: no commit and no pull request touches both. A change that needs both is two pull
requests, the conformance suite first.

  check_change_scope.py           every commit of BASE_SHA..HEAD_SHA, and the range as a whole
  check_change_scope.py --staged  the changes staged for the next commit

Environment:
  BASE_SHA, HEAD_SHA   the commit range to check; without them the program checks nothing
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from collections.abc import Iterable

IMPLEMENTATION = ("crates/",)
CONFORMANCE = ("tests/", "tools/", "vectors/")
# Git names a commit by 40 hexadecimal digits and gives all zeros where a push has no earlier commit.
COMMIT_NAME_DIGITS = 40
NO_COMMIT = frozenset({"", "0" * COMMIT_NAME_DIGITS})
# The digits of a commit name shown in a message, as `git log --abbrev=12` shows them.
SHOWN_DIGITS = 12


def touched(paths: Iterable[str], prefixes: tuple[str, ...]) -> list[str]:
    return sorted(path for path in paths if path.startswith(prefixes))


def scope_error(label: str, paths: Iterable[str]) -> str | None:
    """The error of one change, or None when it keeps to one side."""
    paths = list(paths)
    implementation, conformance = touched(paths, IMPLEMENTATION), touched(paths, CONFORMANCE)
    if not implementation or not conformance:
        return None
    return (
        f"{label} changes both the implementation ({', '.join(implementation)}) and its conformance "
        f"suite ({', '.join(conformance)}); split it into two changes"
    )


def git(*arguments: str) -> list[str]:
    output = subprocess.run(["git", *arguments], check=True, capture_output=True, text=True).stdout
    return [line for line in output.splitlines() if line]


def commit_paths(commit: str) -> list[str]:
    return git("diff-tree", "-r", "--name-only", "--no-commit-id", "-m", "--first-parent", "--root", commit)


def range_errors(base: str, head: str) -> list[str]:
    errors = []
    for commit in git("rev-list", "--reverse", f"{base}..{head}"):
        error = scope_error(f"commit {commit[:SHOWN_DIGITS]}", commit_paths(commit))
        if error:
            errors.append(error)
    whole = scope_error(
        f"the range {base[:SHOWN_DIGITS]}..{head[:SHOWN_DIGITS]}", git("diff", "--name-only", base, head)
    )
    if whole:
        errors.append(whole)
    return errors


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--staged", action="store_true", help="check the changes staged for the next commit")
    arguments = parser.parse_args(argv)
    if arguments.staged:
        error = scope_error("the staged change", git("diff", "--cached", "--name-only"))
        errors = [error] if error else []
    else:
        base, head = os.environ.get("BASE_SHA", ""), os.environ.get("HEAD_SHA", "")
        if base in NO_COMMIT or head in NO_COMMIT:
            print("change scope: no commit range given, nothing to check")
            return 0
        errors = range_errors(base, head)
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    print(f"change scope: {len(errors)} errors")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

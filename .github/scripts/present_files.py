#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""The tracked files that a sparse checkout keeps in the working tree.

A sparse checkout (git sparse-checkout) leaves some tracked files out of the working tree and
marks each of them in the index (skip-worktree). The checks of this repository pass over exactly
those files. A tracked file that is missing for any other reason keeps its place in the list, so
that the check that reads it fails.

Run: python3 .github/scripts/present_files.py PATHSPEC...
prints the files of the current repository that match, each ended by a zero byte, for `xargs -0`.

Run: python3 .github/scripts/present_files.py --left-out-links
prints options for lychee in the same way, which pass over the links to files left out.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

# `git ls-files -t` puts this tag and a space before the name of a file left out of the working tree.
LEFT_OUT_TAG = "S"
LEFT_OUT_LINKS = "--left-out-links"


def tracked_files(root: Path, pathspecs: list[str] | None = None) -> tuple[list[str], list[str]]:
    """The tracked files that match: those of the working tree and those left out of it."""
    command = ["git", "ls-files", "-t", "-z", "--", *(pathspecs or [])]
    listed = subprocess.run(command, cwd=root, capture_output=True, text=True, check=True).stdout
    present: list[str] = []
    left_out: list[str] = []
    for entry in listed.split("\0"):
        tag, _, name = entry.partition(" ")
        if name:
            (left_out if tag == LEFT_OUT_TAG else present).append(name)
    return present, left_out


def folders_of(name: str) -> set[str]:
    return {str(folder) for folder in PurePosixPath(name).parents}


def left_out_places(present: list[str], left_out: list[str]) -> list[str]:
    """The places that hold only files left out: the topmost folders, and files beside present ones."""
    kept = {folder for name in present for folder in folders_of(name)}
    places = {
        next((folder for folder in sorted(folders_of(name), key=len) if folder not in kept), name) for name in left_out
    }
    return sorted(places)


def main(argv: list[str]) -> int:
    root = Path.cwd()
    if argv == [LEFT_OUT_LINKS]:
        places = left_out_places(*tracked_files(root))
        printed = [f"--exclude=^{re.escape((root / place).as_uri())}(/|#|$)" for place in places]
    else:
        printed, _ = tracked_files(root, argv)
    sys.stdout.write("".join(f"{name}\0" for name in printed))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Compares the public interface of the packages for crates.io with that of the last release.

The last release is the one that check_versions.py takes. A release of the same major version may add to the
interface and change nothing else (docs/versioning.md); cargo-semver-checks finds what was removed or changed.
Against a release candidate the result is printed and never fails, since a candidate may change anything;
without any tag nothing is compared.

Usage: python3 .github/scripts/check_rust_interface.py [--against COMMIT]
It needs cargo-semver-checks; COMMIT stands in for the last release, to try the check before the first one.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path
from typing import Any

import check_packages
import check_versions
import release_notes

ROOT = Path(__file__).resolve().parents[2]


def command(baseline: str) -> list[str]:
    """The command that names every change of the packages that needs a new major version."""
    packages = [argument for package in sorted(check_packages.PUBLISHED) for argument in ("--package", package)]
    return ["cargo", "semver-checks", *packages, "--baseline-rev", baseline, "--release-type", "minor"]


def new_major(old: check_versions.Version, new: check_versions.Version) -> bool:
    """Whether the release has a later major version, so that it may change anything."""
    return new.major > old.major


def main(arguments: list[str]) -> int:
    """Runs the comparison."""
    parser: Any = argparse.ArgumentParser(description="Compares the public interface of the packages.")
    parser.add_argument("--against", metavar="COMMIT", help="compare with this commit in place of the last release")
    options = parser.parse_args(arguments)
    if options.against:
        return subprocess.run(command(options.against), cwd=ROOT, check=False).returncode
    tags = check_versions.git("tag", "--list", f"{check_versions.TAG_PREFIX}*").split()
    found = check_versions.last_release(tags)
    if found is None:
        print("There is no release yet: nothing to compare with.")
        return 0
    tag, tagged = found
    current = check_versions.parse_version(release_notes.release_version())
    if current is not None and new_major(tagged, current):
        print(f"{current} is a new major version after {tag}: its interface may change.")
        return 0
    status = subprocess.run(command(tag), cwd=ROOT, check=False).returncode
    if status and tagged.suffix:
        print(f"note, {tag} is a candidate: the interface may still change")
        return 0
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

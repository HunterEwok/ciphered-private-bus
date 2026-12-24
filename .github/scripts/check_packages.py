#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks what each package for crates.io holds.

The packages are the crates of the workspace whose manifest allows a publication. Each holds its README
and its license, holds no test data, and has a name that begins with that of the project, because
the short name `cpb` belongs to another crate there. Only the crates of this list may be published, so
that a new crate does not get there by a line of its manifest alone.

Usage: python3 .github/scripts/check_packages.py
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
PUBLISHED = frozenset(
    {
        "ciphered-private-bus",
        "ciphered-private-bus-application-protocols",
        "ciphered-private-bus-mldsa-native",
    }
)
NEEDED_FILES = ("LICENSE", "README.md")
TEST_DATA = "testdata/"


def publishable(metadata: dict[str, Any]) -> list[str]:
    """The names of the packages whose manifest allows a publication, from `cargo metadata`."""
    # Cargo gives null for `publish = true` and an empty list for `publish = false`.
    return sorted(package["name"] for package in metadata["packages"] if package["publish"] != [])


def compare_names(names: Iterable[str]) -> list[str]:
    """What is wrong with the list of the packages that may be published."""
    found = set(names)
    return [
        *(
            f"{name}: its manifest allows a publication, and the list here does not"
            for name in sorted(found - PUBLISHED)
        ),
        *(f"{name}: its manifest allows no publication" for name in sorted(PUBLISHED - found)),
    ]


def check_files(package: str, files: list[str]) -> list[str]:
    """What is wrong with the files of a package."""
    missing = [f"{package}: has no {file}" for file in NEEDED_FILES if file not in files]
    return missing + [f"{package}: holds test data, {file}" for file in files if file.startswith(TEST_DATA)]


def cargo(*arguments: str) -> str:
    """The output of cargo in the repository."""
    return subprocess.run(["cargo", *arguments], cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True).stdout


def main() -> int:
    """Checks every package and prints what is wrong."""
    names = publishable(json.loads(cargo("metadata", "--no-deps", "--locked", "--format-version", "1")))
    errors = compare_names(names)
    for name in names:
        files = cargo("package", "--locked", "--allow-dirty", "--list", "--package", name).splitlines()
        print(f"{name}: {len(files)} files")
        errors.extend(check_files(name, files))
    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

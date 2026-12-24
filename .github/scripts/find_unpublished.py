#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Says which packages of this version crates.io does not have yet.

The workflow publish.yml sends packages without a stored key, and crates.io allows that only for a package
it already has: the first version of each is published by hand. So the script writes to the standard output,
for the workflow, `packages=` with the arguments for Cargo that name the packages to send. The list is
empty if crates.io has this version of every package, or if a package is not there at all.

Usage: python3 .github/scripts/find_unpublished.py
"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from http import HTTPStatus

import check_packages
import release_notes

INDEX = "https://index.crates.io"
TIMEOUT_SECONDS = 30
# The folders of the index are the first two pairs of letters of a name of four letters or more.
PAIR = 2


def index_path(package: str) -> str:
    """Where the index keeps a package with a name of four letters or more."""
    return f"{package[:PAIR]}/{package[PAIR : 2 * PAIR]}/{package}"


def read_index(package: str) -> str | None:
    """The versions of a package in the index, a line of JSON for each; None if it has no such package."""
    try:
        # The address is that of the index and always https.
        address = f"{INDEX}/{index_path(package)}"
        with urllib.request.urlopen(address, timeout=TIMEOUT_SECONDS) as reply:  # noqa: S310
            return reply.read().decode()
    except urllib.error.HTTPError as error:
        if error.code == HTTPStatus.NOT_FOUND:
            return None
        raise


def published_versions(entry: str) -> set[str]:
    """The versions in an entry of the index, the withdrawn ones too: their numbers are used."""
    return {json.loads(line)["vers"] for line in entry.splitlines() if line}


def packages_to_send(version: str, names: list[str], read: Callable[[str], str | None]) -> tuple[list[str], str]:
    """The packages to send, and why these."""
    entries = {name: read(name) for name in names}
    unknown = [name for name, entry in entries.items() if entry is None]
    if unknown:
        return [], f"the first version of a package is published by hand; crates.io has no {', '.join(unknown)}"
    missing = [name for name, entry in entries.items() if version not in published_versions(entry or "")]
    if not missing:
        return [], f"crates.io has version {version} of every package"
    return missing, f"crates.io has no version {version} of {', '.join(missing)}"


def main() -> int:
    """Looks at crates.io and writes what to send."""
    packages, reason = packages_to_send(release_notes.release_version(), sorted(check_packages.PUBLISHED), read_index)
    print(f"::notice::{reason}", file=sys.stderr)
    print(f"packages={' '.join(f'--package {package}' for package in packages)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

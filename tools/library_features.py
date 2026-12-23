#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Names the build features of a package without the ones that bring in a part to leave out.

Reads what `cargo metadata --no-deps` says of a workspace from the standard input and prints the
features to build PACKAGE with, separated by commas: every feature but PART and those that switch
PART on, directly or through another feature. A part the interface lets a build leave out (api.md
2.7) is left out so whatever else the package offers.

    cargo metadata --no-deps --format-version 1 | python3 tools/library_features.py PACKAGE PART
"""

from __future__ import annotations

import json
import sys

USAGE_ERROR = 2
ARGUMENT_COUNT = 2


def features_without(features: dict[str, list[str]], part: str) -> list[str]:
    """The features of `features`, each with those it switches on, that do not bring in `part`."""
    brings_in = {part}
    grown = True
    while grown:
        more = {name for name, enabled in features.items() if brings_in & set(enabled)} - brings_in
        brings_in |= more
        grown = bool(more)
    return sorted(set(features) - brings_in)


def main(arguments: list[str]) -> int:
    if len(arguments) != ARGUMENT_COUNT:
        print("usage: python3 tools/library_features.py PACKAGE PART", file=sys.stderr)
        return USAGE_ERROR
    package, part = arguments
    packages = {entry["name"]: entry["features"] for entry in json.load(sys.stdin)["packages"]}
    if part not in packages.get(package, {}):
        print(f"the package {package} has no feature {part}", file=sys.stderr)
        return 1
    print(",".join(features_without(packages[package], part)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

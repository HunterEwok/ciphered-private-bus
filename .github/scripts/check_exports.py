#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks that a static library defines exactly the functions of its headers.

A program that links the library finds only the functions it calls, so a missing one shows in the
program of an application. The check reads the symbol table of the library that is released, with
nm, and compares it with docs/spec/api.toml, from which include/cpb.h is built, and with
include/cpb_application_protocols.toml.

Usage: python3 .github/scripts/check_exports.py core|protocols LIBRARY
"""

from __future__ import annotations

import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / "docs" / "spec" / "api.toml"
PROTOCOLS = ROOT / "include" / "cpb_application_protocols.toml"
# The library of the application protocols holds the core too.
INTERFACES = {"core": (CORE,), "protocols": (CORE, PROTOCOLS)}
PREFIX = "cpb_"
# The type that nm gives a global symbol of the code.
FUNCTION = "T"


def declared(interface: str) -> set[str]:
    """The names of the functions of an interface, given as TOML text."""
    return {function["name"] for function in tomllib.loads(interface)["function"]}


def exported(symbols: str) -> set[str]:
    """The names of the functions of the bus in the output of `nm --format=posix`."""
    rows = (line.split() for line in symbols.splitlines())
    names = {row[0] for row in rows if row[1:2] == [FUNCTION]}
    return {name for name in names if name.startswith(PREFIX)}


def compare(headers: set[str], library: set[str]) -> list[str]:
    """What is wrong with the functions of a library."""
    return [
        *(f"{name}: a header declares it, and the library does not define it" for name in sorted(headers - library)),
        *(f"{name}: the library defines it, and no header declares it" for name in sorted(library - headers)),
    ]


def main(arguments: list[str]) -> int:
    """Compares the library with its headers and prints what is wrong."""
    try:
        name, library = arguments
        interfaces = INTERFACES[name]
    except (KeyError, ValueError):
        print(__doc__, file=sys.stderr)
        return 2
    headers = set().union(*(declared(path.read_text(encoding="utf-8")) for path in interfaces))
    command = ["nm", "--extern-only", "--defined-only", "--format=posix", library]
    symbols = subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True).stdout
    errors = compare(headers, exported(symbols))
    for error in errors:
        print(error, file=sys.stderr)
    print(f"{library}: {len(headers)} functions declared, {len(errors)} errors")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

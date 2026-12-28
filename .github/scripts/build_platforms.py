#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Builds the static libraries of both C interfaces for the platforms of .github/platforms.toml.

  build_platforms.py build GROUP     builds every platform of the group, as a release does
  build_platforms.py table           writes the table of docs/platforms.md
  build_platforms.py table --check   fails if the table is not the one of platforms.toml

A static library needs no linker and no C library of its platform, so every platform builds on any
machine with Rust. Every platform of a group is built, also after one has failed.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
PLATFORMS = ROOT / ".github" / "platforms.toml"
DOCUMENT = ROOT / "docs" / "platforms.md"
TABLE_BEGIN = "<!-- The table is built from .github/platforms.toml by .github/scripts/build_platforms.py. -->"
TABLE_END = "<!-- End of the table. -->"

LIBRARY_PACKAGES = ("cpb-ffi", "cpb-application-protocols-ffi")
RELEASE_PROFILE = "release"
FROM_SOURCE = "source"
XTENSA = "xtensa"
XTENSA_TOOLCHAIN = "+xtensa"
KNOWN_KEYS = frozenset({"system", "group", "standard_library", "compiler", "tests"})
# What the table says of the tests of a platform.
TESTS = {
    "machine": "Built; tests run on this platform",
    "emulator": "Built; tests run on an emulator",
    None: "Built",
}
# Targets of Rust without an operating system have no `std`.
WITHOUT_SYSTEM = "-none-"


class PlatformError(Exception):
    """platforms.toml or the document cannot be used, and why."""


@dataclass(frozen=True)
class Platform:
    """A platform of platforms.toml."""

    triple: str
    system: str
    group: str
    standard_library: str | None = None
    compiler: str | None = None
    tests: str | None = None

    def libraries_from_source(self) -> str | None:
        """The libraries of the compiler that have to be built for the target, for -Z build-std."""
        if self.standard_library is None and self.compiler is None:
            return None
        return "core,alloc" if WITHOUT_SYSTEM in self.triple else "std,panic_abort"


def read_platforms(text: str) -> list[Platform]:
    """Reads the text of platforms.toml."""
    platforms = []
    for triple, table in tomllib.loads(text)["platform"].items():
        unknown = table.keys() - KNOWN_KEYS
        if unknown:
            raise PlatformError(f"{triple}: unknown keys {', '.join(sorted(unknown))}")
        platform = Platform(triple, **table)
        if platform.standard_library not in {None, FROM_SOURCE}:
            raise PlatformError(f"{triple}: unknown standard_library {platform.standard_library}")
        if platform.compiler not in {None, XTENSA}:
            raise PlatformError(f"{triple}: unknown compiler {platform.compiler}")
        if platform.tests not in TESTS:
            raise PlatformError(f"{triple}: unknown tests {platform.tests}")
        platforms.append(platform)
    return platforms


def cargo_command(platform: Platform, asked: list[str], packages: Iterable[str], profile: str) -> list[str]:
    """What Cargo is told for a platform: the subcommand `asked` for the packages, with a profile of Cargo.toml."""
    toolchain = [XTENSA_TOOLCHAIN] if platform.compiler == XTENSA else []
    named = [argument for package in packages for argument in ("--package", package)]
    libraries = platform.libraries_from_source()
    from_source = ["-Z", f"build-std={libraries}"] if libraries else []
    chosen = ["--profile", profile, "--locked", *named, "--target", platform.triple]
    return ["cargo", *toolchain, *asked, *chosen, *from_source]


def build_command(platform: Platform) -> list[str]:
    """The command that builds both libraries for a platform."""
    return cargo_command(platform, ["build"], LIBRARY_PACKAGES, RELEASE_PROFILE)


def whole_library_commands(platform: Platform, profile: str) -> list[list[str]]:
    """The commands that build both libraries with a profile that optimizes a whole library at once: Cargo does so
    only when it is asked for one static library alone."""
    asked = ["rustc", "--crate-type", "staticlib"]
    return [cargo_command(platform, asked, [package], profile) for package in LIBRARY_PACKAGES]


def build_environment(platform: Platform) -> dict[str, str]:
    """What the build of a platform adds to the environment."""
    # Allows the unstable option build-std in the compiler of rust-toolchain.toml.
    return {"RUSTC_BOOTSTRAP": "1"} if platform.libraries_from_source() else {}


def prepare_commands(platforms: Iterable[Platform]) -> list[list[str]]:
    """What the toolchain of rust-toolchain.toml needs before the builds."""
    own = [platform for platform in platforms if platform.compiler is None]
    ready = [platform.triple for platform in own if platform.standard_library is None]
    commands = [["rustup", "target", "add", *ready]] if ready else []
    if len(ready) < len(own):
        commands.append(["rustup", "component", "add", "rust-src"])
    return commands


def run(command: list[str], environment: dict[str, str]) -> bool:
    """Runs a command in the repository and says whether it passed."""
    print("+", *(f"{name}={value}" for name, value in environment.items()), *command, flush=True)
    return subprocess.run(command, cwd=ROOT, env={**os.environ, **environment}, check=False).returncode == 0


def build_group(platforms: list[Platform], group: str) -> int:
    """Builds every platform of a group and names the ones that failed."""
    chosen = [platform for platform in platforms if platform.group == group]
    for command in prepare_commands(chosen):
        if not run(command, {}):
            return 1
    failed = [platform for platform in chosen if not run(build_command(platform), build_environment(platform))]
    print(f"{group}: {len(chosen) - len(failed)} of {len(chosen)} platforms build")
    for platform in failed:
        print(f"does not build: {platform.triple} ({platform.system})", file=sys.stderr)
    return 1 if failed else 0


def table_text(platforms: Iterable[Platform]) -> str:
    """The table of docs/platforms.md."""
    rows = [f"| {each.system} | `{each.triple}` | {TESTS[each.tests]} |" for each in platforms]
    return "\n".join(["| Platform | Rust target | In CI |", "| --- | --- | --- |", *rows])


def with_table(document: str, table: str) -> str:
    """The document with the table between its two marks."""
    if document.count(TABLE_BEGIN) != 1 or document.count(TABLE_END) != 1:
        raise PlatformError(f"{DOCUMENT.name} needs the marks of the table, each once")
    before, _, rest = document.partition(TABLE_BEGIN)
    _, _, after = rest.partition(TABLE_END)
    return f"{before}{TABLE_BEGIN}\n\n{table}\n\n{TABLE_END}{after}"


def write_table(platforms: list[Platform], *, check: bool) -> int:
    """Writes the table, or with `check` only compares it."""
    document = DOCUMENT.read_text(encoding="utf-8")
    wanted = with_table(document, table_text(platforms))
    if wanted == document:
        return 0
    if check:
        print(f"{DOCUMENT.name}: run python3 .github/scripts/build_platforms.py table", file=sys.stderr)
        return 1
    DOCUMENT.write_text(wanted, encoding="utf-8")
    return 0


def main(arguments: list[str]) -> int:
    """Runs the command line."""
    platforms = read_platforms(PLATFORMS.read_text(encoding="utf-8"))
    parser: Any = argparse.ArgumentParser(description="Builds the static libraries for every platform.")
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build")
    build.add_argument("group", choices=sorted({platform.group for platform in platforms}))
    table = commands.add_parser("table")
    table.add_argument("--check", action="store_true", help="fail if the table of the document differs")
    options = parser.parse_args(arguments)
    if options.command == "build":
        return build_group(platforms, options.group)
    return write_table(platforms, check=options.check)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except PlatformError as error:
        print(f"build_platforms: {error}", file=sys.stderr)
        sys.exit(1)

#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Builds the static libraries of both C interfaces so that the same commit gives the same bytes.

  reproducible_build.py build TARGET FOLDER   builds both libraries and puts them into the folder
  reproducible_build.py check TARGET          builds them twice, in different places, and compares

A library otherwise holds the folders of its build: that of the repository, that of Cargo with the
sources of the dependencies, and that of the compiler with the source of the standard library, if the
component rust-src is installed. The compiler replaces each by a fixed name.

The crate `p256` is compiled in two units, every other in one (Cargo.toml). A function that one unit
takes from another gets a longer name, by default with a hash of the intermediate code of its unit. LLVM
does not always write that code in the same order, though the machine code is the same, so the hash can
change from build to build. An option of LLVM takes the name of the unit instead of the hash. One unit
needs no such names, but then on x86-64 the field multiplication of P-256 is not inlined, and a new
session takes 9 % more instructions.

`check` builds in repositories and Cargo folders of different names and lengths. Its two builds share the
machine, its operating system and the installed compiler, so differences between those stay unseen.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import build_platforms
import measure_library

ROOT = Path(__file__).resolve().parents[2]

# The names that stand in a library for the folders of its build.
SOURCE_NAME = "/source"
CARGO_NAME = "/cargo"
# The name the compiler itself gives its standard library when its source is not installed.
COMPILER_NAME = "/rustc"
STANDARD_LIBRARY = Path("lib", "rustlib", "src", "rust")
# Names a function shared between two units of a crate by its unit, not by a hash of the unit's code.
NAMES_BY_UNIT = "-Cllvm-args=-use-source-filename-for-promoted-locals"
C_COMPILER = "clang"
C_ARCHIVER = "llvm-ar"
FLAG_SEPARATOR = "\x1f"
COMMIT_FIELD = "commit-hash: "

# Two folders of different lengths, so that a path left in a library also moves what follows it.
PLACES = ("first", "second-build-in-a-longer-folder")
SHOWN_MEMBERS = 20
# The libraries with every part, as `cargo build --release` makes them.
WHOLE_INTERFACE = measure_library.Build([], [])


class BuildError(Exception):
    """A build or a tool failed."""


@dataclass(frozen=True)
class Place:
    """Where a build runs: the folder of the repository and the folder of Cargo."""

    source: Path
    cargo_home: Path


def run(command: list[str], folder: Path, environment: dict[str, str] | None = None) -> str:
    """Runs a command and returns what it prints."""
    done = subprocess.run(
        command, cwd=folder, env={**os.environ, **(environment or {})}, stdout=subprocess.PIPE, text=True, check=False
    )
    if done.returncode != 0:
        raise BuildError(f"{' '.join(command)}: exit code {done.returncode}")
    return done.stdout


def compiler_flags(place: Place, sysroot: Path, commit: str) -> list[str]:
    """The flags that make the names in a library independent of the folders and of the run of a build."""
    names = (
        (place.source, SOURCE_NAME),
        (place.cargo_home, CARGO_NAME),
        (sysroot / STANDARD_LIBRARY, f"{COMPILER_NAME}/{commit}"),
    )
    return [*(f"--remap-path-prefix={folder}={name}" for folder, name in names), NAMES_BY_UNIT]


def c_compiler_flags(place: Place) -> list[str]:
    """The same for a library in C, which holds the folders of the repository and of Cargo."""
    names = ((place.source, SOURCE_NAME), (place.cargo_home, CARGO_NAME))
    return [f"-ffile-prefix-map={folder}={name}" for folder, name in names]


def compiler_commit(version: str) -> str:
    """The commit of the compiler, from the output of `rustc -vV`."""
    for line in version.splitlines():
        if line.startswith(COMMIT_FIELD):
            return line.removeprefix(COMMIT_FIELD)
    raise BuildError("rustc -vV names no commit")


def build_environment(
    platform: build_platforms.Platform, place: Place, rustflags: Iterable[str] = ()
) -> dict[str, str]:
    """The environment of a build in a place, with more flags for the compiler of Rust."""
    sysroot = Path(run(["rustc", "--print", "sysroot"], place.source).strip())
    commit = compiler_commit(run(["rustc", "-vV"], place.source))
    return {
        **build_platforms.build_environment(platform),
        "CARGO_HOME": str(place.cargo_home),
        # Cargo splits RUSTFLAGS at spaces and nowhere else, and so are the flags of a build split here.
        "CARGO_ENCODED_RUSTFLAGS": FLAG_SEPARATOR.join(
            [*compiler_flags(place, sysroot, commit), *(part for flag in rustflags for part in flag.split())]
        ),
        # A build that holds a library in C (crates/cpb-mldsa-native/build.rs) compiles it with Clang, which
        # knows every target; no other build calls a C compiler.
        "CC": C_COMPILER,
        "AR": C_ARCHIVER,
        "CFLAGS": " ".join(c_compiler_flags(place)),
    }


def library_files(folder: Path) -> list[Path]:
    """The static libraries that a build left in its folder."""
    names = [package.replace("-", "_") for package in build_platforms.LIBRARY_PACKAGES]
    files = [folder / file for name in names for file in (f"lib{name}.a", f"{name}.lib") if (folder / file).is_file()]
    if len(files) != len(names):
        raise BuildError(f"{folder}: {len(files)} static libraries, expected {len(names)}")
    return files


def build(
    platform: build_platforms.Platform, place: Place, wanted: measure_library.Build = WHOLE_INTERFACE
) -> list[Path]:
    """Makes the build `wanted` of both libraries in a place and returns their files."""
    target_folder = place.source / "target" / "reproducible"
    if wanted.is_whole_at_once:
        commands = build_platforms.whole_library_commands(platform, wanted.profile)
    elif wanted.profile == build_platforms.RELEASE_PROFILE:
        commands = [build_platforms.build_command(platform)]
    else:
        raise BuildError(f"the profile {wanted.profile} does not optimize the whole library at once")
    environment = build_environment(platform, place, wanted.rustflags)
    for command in commands:
        run([*command, *wanted.cargo_arguments, "--target-dir", str(target_folder)], place.source, environment)
    return library_files(target_folder / platform.triple / wanted.profile)


def copy_source(folder: Path) -> None:
    """Copies the files of the repository, without what builds left there."""
    listed = run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], ROOT)
    for name in filter(None, listed.split("\0")):
        if (ROOT / name).is_file():
            (folder / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, folder / name)


def read_members(library: Path) -> dict[str, bytes]:
    """The object files of a static library, by name; an empty table if no archiver reads it."""
    archiver = shutil.which("llvm-ar") or shutil.which("ar")
    if archiver is None:
        return {}
    names = subprocess.run([archiver, "t", library], capture_output=True, text=True, check=False).stdout.split()
    return {
        name: subprocess.run([archiver, "p", library, name], capture_output=True, check=False).stdout for name in names
    }


def differing_members(first: dict[str, bytes], second: dict[str, bytes]) -> list[str]:
    """The names of the object files that differ, or that only one library has."""
    return sorted(name for name in first.keys() | second.keys() if first.get(name) != second.get(name))


def compare(pairs: Iterable[tuple[Path, Path]]) -> bool:
    """Compares the libraries of two builds and names what differs."""
    equal = True
    for first, second in pairs:
        if first.read_bytes() == second.read_bytes():
            print(f"{first.name}: the same {first.stat().st_size} bytes in both builds")
            continue
        equal = False
        members = differing_members(read_members(first), read_members(second))
        print(f"{first.name}: the two builds differ, in {len(members)} object files", file=sys.stderr)
        for member in members[:SHOWN_MEMBERS]:
            print(f"  {member}", file=sys.stderr)
    return equal


def check(
    platform: build_platforms.Platform, wanted: measure_library.Build = WHOLE_INTERFACE, kept: Path | None = None
) -> int:
    """Builds the libraries in two places, compares them and copies those of the first build into `kept`."""
    results = []
    with tempfile.TemporaryDirectory() as temporary:
        for name in PLACES:
            place = Place(Path(temporary, name, "repository").resolve(), Path(temporary, f"cargo-{name}").resolve())
            place.source.mkdir(parents=True)
            place.cargo_home.mkdir()
            copy_source(place.source)
            results.append(build(platform, place, wanted))
        if not compare(zip(*results, strict=True)):
            return 1
        if kept is not None:
            copy_libraries(results[0], kept)
        return 0


def copy_libraries(files: Iterable[Path], folder: Path) -> None:
    """Copies the libraries of a build into a folder."""
    folder.mkdir(parents=True, exist_ok=True)
    for file in files:
        shutil.copy2(file, folder / file.name)
        print(folder / file.name)


def deliver(platform: build_platforms.Platform, folder: Path) -> int:
    """Builds the libraries from this repository and copies them into a folder."""
    cargo_home = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo").resolve()
    copy_libraries(build(platform, Place(ROOT, cargo_home)), folder)
    return 0


def main(arguments: list[str]) -> int:
    """Runs the command line."""
    platforms = {
        platform.triple: platform
        for platform in build_platforms.read_platforms(build_platforms.PLATFORMS.read_text(encoding="utf-8"))
    }
    parser: Any = argparse.ArgumentParser(description="Builds the static libraries byte for byte the same.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("build", "check"):
        command = commands.add_parser(name)
        command.add_argument("target", choices=sorted(platforms), metavar="TARGET")
        if name == "build":
            command.add_argument("folder", type=Path)
    options = parser.parse_args(arguments)
    platform = platforms[options.target]
    for preparation in build_platforms.prepare_commands([platform]):
        run(preparation, ROOT)
    return check(platform) if options.command == "check" else deliver(platform, options.folder)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (BuildError, build_platforms.PlatformError) as error:
        print(f"reproducible_build: {error}", file=sys.stderr)
        sys.exit(1)

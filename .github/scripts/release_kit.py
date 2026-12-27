#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Builds the files of a release: an archive for each target of .github/release.toml and the source.

  release_kit.py targets                  writes the lists of targets for the jobs of release-files.yml
  release_kit.py pack TARGET FOLDER       builds the libraries twice, compares them and packs an archive
  release_kit.py source FOLDER            packs the files of the commit
  release_kit.py dependencies FOLDER      writes the list of dependencies in the format CycloneDX
  release_kit.py checksums FOLDER         writes SHA256SUMS of every file in the folder

The same commit gives the same bytes: the libraries are those of reproducible_build.py, and an archive
holds its files in the order of their names, with the time of the commit and without the names of a user.
`pack` needs the component llvm-tools of the toolchain, and `dependencies` needs cargo-cyclonedx.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import uuid
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import build_platforms
import check_versions
import measure_library
import release_notes
import reproducible_build

ROOT = Path(__file__).resolve().parents[2]
TARGETS = ROOT / ".github" / "release.toml"
README = ROOT / ".github" / "release-readme.txt"
HEADERS = (ROOT / "include" / "cpb.h", ROOT / "include" / "cpb_application_protocols.h")
LIBRARY_PACKAGE = "cpb-application-protocols-ffi"
PROJECT = "ciphered-private-bus"
CHECKSUMS = "SHA256SUMS"
LICENSES = "THIRD-PARTY-LICENSES.txt"
# How the files with the text of a license begin.
LICENSE_NAMES = ("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE")
# The licenses of the library of Rust, whose texts are in the toolchain.
RUST_LICENSES = ("Apache-2.0", "LLVM-exception", "MIT")
WINDOWS = "-windows-"
READABLE = 0o644
# The bits of the mode of a file in the external attributes of a zip archive.
MODE_SHIFT = 16
RULE = "=" * 100
# The field of a list in the format CycloneDX that tells it from every other list.
SERIAL_NUMBER = "serialNumber"
# What each library of the kit is, by the name of its package.
DESCRIPTIONS = {
    "cpb_ffi": "The library of `include/cpb.h`",
    "cpb_application_protocols_ffi": "The library of both headers",
}
BUILDS = {
    "full": "the whole interface, cipher suites 0x0001 to 0x0004",
    "without-host": "a device that never hosts a group, cipher suites 0x0001 to 0x0004",
    "without-host-suite-0x0001": "a device that never hosts a group, cipher suite 0x0001 alone",
}
USE = {
    "unix": """```sh
cc -std=c11 -I include program.c lib/libcpb_ffi.a -o program
```""",
    "windows": """The libraries use the dynamic runtime of Visual C++, so a program is compiled with `/MD`:

```bat
cl /std:c11 /MD /I include program.c lib\\cpb_ffi.lib
```""",
    "device": """A panic stops the device in a loop until it is reset, so a device needs a watchdog timer. The part
of the interface that a build leaves out answers `CPB_STATUS_NOT_BUILT`.""",
}


class KitError(Exception):
    """A file of the release cannot be made, and why."""


@dataclass(frozen=True)
class Target:
    """A target of release.toml."""

    triple: str
    builds: list[str]
    machine: str | None = None
    suite: bool = False

    @property
    def windows(self) -> bool:
        """Whether the target is Windows, whose users expect a zip archive."""
        return WINDOWS in self.triple


def read_targets(text: str) -> dict[str, Target]:
    """Reads the text of release.toml."""
    return {triple: Target(triple, **table) for triple, table in tomllib.loads(text)["target"].items()}


def job_lists(targets: dict[str, Target]) -> dict[str, list[dict[str, str]]]:
    """The targets of each job of the workflow: those that are built, run a program, and run the suite."""
    return {
        "archives": [{"target": triple} for triple in targets],
        "programs": [{"target": each.triple, "machine": each.machine} for each in targets.values() if each.machine],
        "suites": [{"target": each.triple, "machine": each.machine} for each in targets.values() if each.suite],
    }


def archive_name(target: Target, version: str) -> str:
    """The name of the archive of a target, without its suffix, and of the folder in it."""
    return f"{PROJECT}-{version}-{target.triple}"


def library_folder(target: Target, build: str) -> str:
    """The folder of the libraries of a build in an archive: with one build, `lib` itself."""
    return "lib" if len(target.builds) == 1 else f"lib/{build}"


def library_name(target: Target, crate: str) -> str:
    """The name of the file of a static library on the target."""
    return f"{crate}.lib" if target.windows else f"lib{crate}.a"


def readme_text(target: Target, system: str, version: str) -> str:
    """The README of the archive of a target."""
    interfaces = release_notes.read_versions()
    rows = [
        f"| `{library_folder(target, build)}/{library_name(target, crate)}` | {description}: {BUILDS[build]} |"
        for build in target.builds
        for crate, description in DESCRIPTIONS.items()
    ]
    kind = "device" if target.machine is None else "windows" if target.windows else "unix"
    return README.read_text(encoding="utf-8").format(
        version=version,
        target=target.triple,
        system=system,
        api_version=interfaces.bus,
        protocols_version=interfaces.protocols,
        format_version=interfaces.message_format,
        libraries="\n".join(rows),
        use=USE[kind],
        repository=release_notes.REPOSITORY,
    )


def commit_time() -> int:
    """The time of the commit, in seconds since 1970."""
    return int(reproducible_build.run(["git", "log", "-1", "--format=%ct"], ROOT))


def dependencies(target: Target, arguments: list[str]) -> list[dict[str, Any]]:
    """The packages from outside the repository that Cargo builds into the libraries of a target."""
    command = ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target.triple]
    metadata = json.loads(reproducible_build.run(command, ROOT))
    # `cargo metadata` resolves the features of the whole workspace; `cargo tree` knows those of one build.
    tree = ["cargo", "tree", "--locked", "--package", LIBRARY_PACKAGE, "--target", target.triple, *arguments]
    listed = reproducible_build.run([*tree, "--edges", "normal,no-proc-macro", "--prefix", "none"], ROOT)
    used = {tuple(line.split()[:2]) for line in listed.splitlines() if line}
    return sorted(
        (each for each in metadata["packages"] if each["source"] and (each["name"], f"v{each['version']}") in used),
        key=lambda each: (each["name"], each["version"]),
    )


def license_files(package: dict[str, Any]) -> list[Path]:
    """The files of a package that hold the text of its license."""
    folder = Path(package["manifest_path"]).parent
    files = sorted(file for file in folder.iterdir() if file.is_file() and file.name.upper().startswith(LICENSE_NAMES))
    if not files:
        raise KitError(f"{package['name']} {package['version']}: no file with the text of its license")
    return files


def licenses_text(packages: list[dict[str, Any]]) -> str:
    """The licenses of the packages in the libraries, each with its texts, and of the library of Rust itself."""
    parts = ["The static libraries of this archive hold the crates below and a part of the library of Rust.\n"]
    for package in packages:
        title = f"{package['name']} {package['version']}: {package['license']}\n{package['repository'] or ''}".strip()
        texts = [file.read_text(encoding="utf-8").strip() for file in license_files(package)]
        parts.append("\n\n".join([f"{RULE}\n{title}\n{RULE}", *texts]) + "\n")
    sysroot = Path(reproducible_build.run(["rustc", "--print", "sysroot"], ROOT).strip())
    folder = sysroot / "share" / "doc" / "rust" / "licenses"
    title = "The libraries `core` and `compiler_builtins` of Rust\nhttps://github.com/rust-lang/rust"
    texts = [(folder / f"{name}.txt").read_text(encoding="utf-8").strip() for name in RUST_LICENSES]
    parts.append("\n\n".join([f"{RULE}\n{title}\n{RULE}", *texts]) + "\n")
    return "\n".join(parts)


def check_functions(libraries: list[Path]) -> None:
    """Checks that a library defines every function of its headers."""
    sysroot = Path(reproducible_build.run(["rustc", "--print", "target-libdir"], ROOT).strip())
    reader = sysroot.parent / "bin" / "llvm-nm"
    wanted = {
        "cpb_ffi": header_functions(HEADERS[:1]),
        "cpb_application_protocols_ffi": header_functions(HEADERS),
    }
    for library in libraries:
        listed = reproducible_build.run([str(reader), "--defined-only", "--extern-only", "--quiet", str(library)], ROOT)
        # Mach-O puts an underscore before the name of a function.
        names = {line.split()[-1].removeprefix("_") for line in listed.splitlines() if " " in line}
        missing = wanted[library.stem.removeprefix("lib")] - names
        if missing:
            raise KitError(f"{library.name}: does not define {', '.join(sorted(missing))}")


def header_functions(headers: tuple[Path, ...]) -> set[str]:
    """The functions that the descriptions of the headers name."""
    descriptions = [ROOT / path for path in check_versions.INTERFACES[: len(headers)]]
    tables = [tomllib.loads(path.read_text(encoding="utf-8")) for path in descriptions]
    return {function["name"] for table in tables for function in table["function"]}


def write_tar(output: Path, files: dict[str, bytes], moment: int) -> None:
    """Writes a tar archive compressed with gzip that depends on nothing but its arguments."""
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name in sorted(files):
            member = tarfile.TarInfo(name)
            member.size, member.mtime, member.mode = len(files[name]), moment, READABLE
            archive.addfile(member, io.BytesIO(files[name]))
    output.write_bytes(gzip.compress(packed.getvalue(), mtime=0))


def write_zip(output: Path, files: dict[str, bytes], moment: int) -> None:
    """Writes a zip archive that depends on nothing but its arguments."""
    with zipfile.ZipFile(output, "w") as archive:
        for name in sorted(files):
            member = zipfile.ZipInfo(name, time.gmtime(moment)[:6])
            member.compress_type = zipfile.ZIP_DEFLATED
            member.external_attr = READABLE << MODE_SHIFT
            archive.writestr(member, files[name])


def pack(target: Target, folder: Path) -> Path:
    """Builds the libraries of a target twice, compares the builds, and packs the archive."""
    platforms = {
        each.triple: each
        for each in build_platforms.read_platforms(build_platforms.PLATFORMS.read_text(encoding="utf-8"))
    }
    platform = platforms[target.triple]
    for preparation in build_platforms.prepare_commands([platform]):
        reproducible_build.run(preparation, ROOT)
    version = release_notes.release_version()
    builds = measure_library.read_config(measure_library.CONFIG.read_text(encoding="utf-8")).builds
    files = {
        "README.md": readme_text(target, platform.system, version).encode(),
        "LICENSE": (ROOT / "LICENSE").read_bytes(),
        LICENSES: licenses_text(dependencies(target, builds[target.builds[0]].cargo_arguments)).encode(),
        **{f"include/{header.name}": header.read_bytes() for header in HEADERS},
    }
    with tempfile.TemporaryDirectory() as temporary:
        for build in target.builds:
            kept = Path(temporary, build)
            if reproducible_build.check(platform, builds[build].cargo_arguments, kept):
                raise KitError(f"{target.triple}, {build}: two builds of one commit differ")
            libraries = sorted(kept.iterdir())
            check_functions(libraries)
            files |= {f"{library_folder(target, build)}/{file.name}": file.read_bytes() for file in libraries}
    name = archive_name(target, version)
    folder.mkdir(parents=True, exist_ok=True)
    output = folder / f"{name}{'.zip' if target.windows else '.tar.gz'}"
    (write_zip if target.windows else write_tar)(
        output, {f"{name}/{path}": data for path, data in files.items()}, commit_time()
    )
    return output


def pack_source(folder: Path) -> Path:
    """Packs the files of the commit."""
    name = f"{PROJECT}-{release_notes.release_version()}-source"
    archive = subprocess.run(
        ["git", "archive", "--format=tar", f"--prefix={name}/", "HEAD"], cwd=ROOT, check=True, stdout=subprocess.PIPE
    ).stdout
    folder.mkdir(parents=True, exist_ok=True)
    output = folder / f"{name}.tar.gz"
    output.write_bytes(gzip.compress(archive, mtime=0))
    return output


def with_serial_number(text: str) -> str:
    """The list of dependencies with a serial number, which the attestation of a list asks for.

    cargo-cyclonedx leaves the number out when it is given the time of the build. This one is made from the list, so
    the same commit gives the same bytes, and another list has another number.
    """
    listed = json.loads(text)
    if SERIAL_NUMBER in listed:
        raise KitError("the list of dependencies already has a serial number")
    number = uuid.uuid5(uuid.NAMESPACE_URL, text).urn
    head = {name: listed.pop(name) for name in ("bomFormat", "specVersion")}
    return json.dumps({**head, SERIAL_NUMBER: number, **listed}, indent=2, ensure_ascii=False) + "\n"


def write_dependencies(folder: Path) -> Path:
    """Writes the list of what is built into the library of both headers, for every target together."""
    manifest = Path("crates", LIBRARY_PACKAGE, "Cargo.toml")
    written = ROOT / manifest.parent / f"{LIBRARY_PACKAGE}.cdx.json"
    with tempfile.TemporaryDirectory() as temporary:
        # The tool writes a list beside the manifest of every crate of the workspace, so it works on a copy.
        copy = Path(temporary, "repository")
        copy.mkdir()
        reproducible_build.copy_source(copy)
        command = ["cargo", "cyclonedx", "--format", "json", "--spec-version", "1.5", "--target", "all"]
        reproducible_build.run(
            [*command, "--manifest-path", str(manifest)], copy, {"SOURCE_DATE_EPOCH": str(commit_time())}
        )
        text = (copy / written.relative_to(ROOT)).read_text(encoding="utf-8")
        text = text.replace(copy.resolve().as_uri(), f"file://{reproducible_build.SOURCE_NAME}")
    if tempfile.gettempdir() in text:
        raise KitError("the list of dependencies names a folder of its build")
    folder.mkdir(parents=True, exist_ok=True)
    output = folder / f"{PROJECT}-{release_notes.release_version()}.cdx.json"
    output.write_text(with_serial_number(text), encoding="utf-8")
    return output


def write_checksums(folder: Path) -> Path:
    """Writes the SHA-256 of every file in the folder, as `sha256sum` does."""
    files = sorted(file for file in folder.iterdir() if file.name != CHECKSUMS)
    lines = [f"{hashlib.sha256(file.read_bytes()).hexdigest()}  {file.name}\n" for file in files]
    output = folder / CHECKSUMS
    output.write_text("".join(lines), encoding="utf-8")
    return output


def main(arguments: list[str]) -> int:
    """Runs the command line."""
    targets = read_targets(TARGETS.read_text(encoding="utf-8"))
    parser: Any = argparse.ArgumentParser(description="Builds the files of a release.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("targets")
    archive = commands.add_parser("pack")
    archive.add_argument("target", choices=sorted(targets), metavar="TARGET")
    archive.add_argument("folder", type=Path)
    for name in ("source", "dependencies", "checksums"):
        commands.add_parser(name).add_argument("folder", type=Path)
    options = parser.parse_args(arguments)
    if options.command == "targets":
        for name, entries in job_lists(targets).items():
            print(f"{name}={json.dumps(entries)}")
        return 0
    if options.command == "pack":
        written = pack(targets[options.target], options.folder)
    else:
        makers = {"source": pack_source, "dependencies": write_dependencies, "checksums": write_checksums}
        written = makers[options.command](options.folder)
    print(written)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (KitError, release_notes.NotesError, reproducible_build.BuildError, build_platforms.PlatformError) as error:
        print(f"release_kit: {error}", file=sys.stderr)
        sys.exit(1)

#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Builds the files of a release: the archives of .github/release.toml and the source.

  release_kit.py archives                 writes the lists of archives for the jobs of release-files.yml
  release_kit.py pack ARCHIVE FOLDER      builds the libraries twice, compares them and packs an archive
  release_kit.py memory                   prints the memory of the core that the README of an archive gives
  release_kit.py source FOLDER            packs the files of the commit
  release_kit.py dependencies FOLDER      writes the list of dependencies in the format CycloneDX
  release_kit.py checksums FOLDER         writes SHA256SUMS of every file in the folder

The same commit gives the same bytes: the libraries are those of reproducible_build.py, and an archive
holds its files in the order of their names, with the time of the commit and without the names of a user.
`pack` needs the component llvm-tools of the toolchain, and for an archive for microcontrollers Clang with the
archiver of LLVM and what `memory` needs, a C compiler and an emulator of its platform; `dependencies` needs
cargo-cyclonedx.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import plistlib
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import uuid
import zipfile
from collections.abc import Iterable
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
PROJECT = release_notes.PROJECT
CHECKSUMS = "SHA256SUMS"
LICENSES = "THIRD-PARTY-LICENSES.txt"
# How the files with the text of a license begin.
LICENSE_NAMES = ("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE")
# The licenses of the library of Rust, whose texts are in the toolchain.
RUST_LICENSES = ("Apache-2.0", "LLVM-exception", "MIT")
WINDOWS = "-windows-"
LIBRARY_FOLDER = "lib"
KNOWN_KEYS = frozenset({"system", "target", "targets", "slices", "build", "builds", "zip", "machine", "suite"})
# The package of the workspace that holds a library in C, and the text of the license of that library.
C_LIBRARY_PACKAGE = "ciphered-private-bus-lowmem"
C_LIBRARY_TITLE = "mldsa-native: Apache-2.0 OR ISC OR MIT\nhttps://github.com/pq-code-package/mldsa-native"
C_LIBRARY_LICENSE = ROOT / "crates" / "cpb-mldsa-native" / "mldsa-native" / "LICENSE"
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
LITTLE_MEMORY = "with ML-DSA for little memory"
BUILDS = {
    "full": "the whole interface, cipher suites 0x0001 to 0x0004",
    "without-host-suite-0x0001-microcontroller": "suite 0x0001 alone, which has no post-quantum algorithm",
    "without-host-suite-0x0002-mldsa-native-microcontroller": f"post-quantum suite 0x0002 alone, {LITTLE_MEMORY}",
    "without-host-suite-0x0003-mldsa-native-microcontroller": f"post-quantum suite 0x0003 alone, {LITTLE_MEMORY}",
    "without-host-suite-0x0004-mldsa-native-microcontroller": f"post-quantum suite 0x0004 alone, {LITTLE_MEMORY}",
}
# The name of the XCFramework of each library.
FRAMEWORKS = {"cpb_ffi": "CipheredPrivateBus", "cpb_application_protocols_ffi": "CipheredPrivateBusProtocols"}
FRAMEWORK_SUFFIX = ".xcframework"
SIMULATOR = "simulator"
# The names that Apple gives the processors, by the first part of the target of Rust; and for each the type and
# the subtype of the processor in a file of Mach-O (<mach/machine.h>: CPU_TYPE_ARM64 with CPU_SUBTYPE_ARM64_ALL,
# CPU_TYPE_X86_64 with CPU_SUBTYPE_X86_64_ALL).
PROCESSORS = {"aarch64": "arm64", "x86_64": "x86_64"}
PROCESSOR_TYPES = {"arm64": (0x0100000C, 0), "x86_64": (0x01000007, 3)}
# A universal file (<mach-o/fat.h>): the magic number and the count of the files, then for each file its
# processor, offset, size and the power of two that its offset is a multiple of; every number big-endian.
UNIVERSAL_HEADER = struct.Struct(">II")
UNIVERSAL_ENTRY = struct.Struct(">IIIII")
UNIVERSAL_MAGIC = 0xCAFEBABE
# A static library of a 64-bit processor lies at a multiple of eight bytes.
UNIVERSAL_ALIGNMENT_BITS = 3
USE = {
    "unix": """```sh
cc -std=c11 -I include program.c lib/libcpb_ffi.a -o program
```""",
    "windows": """The libraries use the dynamic runtime of Visual C++, so a program is compiled with `/MD`:

```bat
cl /std:c11 /MD /I include program.c lib\\cpb_ffi.lib
```""",
    "device": """Every build is of a device that never hosts a group, and is optimized for size with the Cargo profile
`microcontroller`. `crates/cpb-ffi/README.md` in the source says what that costs in speed, and how to build a
library that is faster and larger. A panic stops the device in a loop until it is reset, so a device needs a
watchdog timer. The part of the interface that a build leaves out answers `CPB_STATUS_NOT_BUILT`.""",
    "folders": """The folders of `lib` have the names that the Android NDK gives the processors, `ANDROID_ABI` in a
build with CMake, so a build links the library in the folder of its processor.""",
    "framework": """In Xcode, add one of the two frameworks to the target of the application (General, Frameworks,
Libraries, and Embedded Content) and include its header, `cpb.h`. Each framework holds the headers of its
library.""",
}
# The memory of a device, for the README of an archive for microcontrollers.
MEMORY = """
## Memory

A device needs memory for the core and for the stack. `cpb_core_memory_size` computes the memory of the core
from the limits of the device. The table gives it in bytes for two devices, counted with 32-bit pointers, beside
the deepest stack that a call of the library takes and the flash that the whole library `cpb_ffi` takes; a program
that calls only some of its functions takes less.

{table}

{devices}
"""
MEMORY_PROGRAM = ROOT / ".github" / "scripts" / "core_memory.c"
BUS_PACKAGE = "cpb-ffi"
SUITE_FEATURE = "suite-"
# The compiler of C and the emulator of a platform, by its target.
MEMORY_TOOLS = {"armv7-unknown-linux-gnueabihf": ("arm-linux-gnueabihf-gcc", "qemu-arm")}
# The bytes of memory that the core asks for, by the name of a device of release.toml and the build.
Counted = dict[tuple[str, str], int]


class KitError(Exception):
    """A file of the release cannot be made, and why."""


@dataclass(frozen=True)
class Libraries:
    """The libraries of one build in a folder of an archive, or in one library of an XCFramework."""

    folder: str
    # More than one in an XCFramework alone: the processors of one universal library.
    triples: tuple[str, ...]
    build: str


@dataclass(frozen=True)
class Archive:
    """An archive of release.toml."""

    name: str
    libraries: tuple[Libraries, ...]
    system: str | None = None
    machine: str | None = None
    suite: bool = False
    zip: bool = False
    framework: bool = False

    @property
    def triples(self) -> list[str]:
        """The targets of the archive, each once."""
        return list(dict.fromkeys(triple for each in self.libraries for triple in each.triples))

    @property
    def builds(self) -> list[str]:
        """The builds of the archive, each once."""
        return list(dict.fromkeys(each.build for each in self.libraries))

    @property
    def device(self) -> bool:
        """Whether the archive is for targets without an operating system."""
        return all(build_platforms.WITHOUT_SYSTEM in triple for triple in self.triples)


@dataclass(frozen=True)
class Device:
    """A device of release.toml whose core memory the README of an archive for microcontrollers gives."""

    name: str
    limits: dict[str, int]
    default_receive_limit: int


@dataclass(frozen=True)
class Memory:
    """The table `memory` of release.toml."""

    triple: str
    devices: tuple[Device, ...]


def one_of(name: str, table: dict[str, Any], keys: tuple[str, ...]) -> str:
    """The one key of `keys` that the table of an archive has."""
    found = [key for key in keys if key in table]
    if len(found) != 1:
        raise KitError(f"{name}: needs one of {', '.join(keys)}")
    return found[0]


def read_libraries(name: str, table: dict[str, Any]) -> tuple[Libraries, ...]:
    """The libraries of the table of an archive."""
    place = one_of(name, table, ("target", "targets", "slices"))
    kind = one_of(name, table, ("build", "builds"))
    if place == "slices":
        listed = [Libraries(folder, tuple(triples), table[kind]) for folder, triples in table[place].items()]
    elif place == "targets":
        listed = [
            Libraries(f"{LIBRARY_FOLDER}/{folder}", (triple,), table[kind]) for folder, triple in table[place].items()
        ]
    elif kind == "builds":
        listed = [
            Libraries(f"{LIBRARY_FOLDER}/{folder}", (table[place],), build) for folder, build in table[kind].items()
        ]
    else:
        listed = [Libraries(LIBRARY_FOLDER, (table[place],), table[kind])]
    if kind == "builds" and place != "target":
        raise KitError(f"{name}: several builds need one target")
    if any(len(each.triples) > 1 for each in listed) and place != "slices":
        raise KitError(f"{name}: only an XCFramework holds a library of several targets")
    return tuple(listed)


def read_archives(text: str) -> dict[str, Archive]:
    """Reads the archives of the text of release.toml."""
    archives = {}
    for name, table in tomllib.loads(text)["archive"].items():
        unknown = table.keys() - KNOWN_KEYS
        if unknown:
            raise KitError(f"{name}: unknown keys {', '.join(sorted(unknown))}")
        libraries = read_libraries(name, table)
        archive = Archive(
            name,
            libraries,
            table.get("system"),
            table.get("machine"),
            table.get("suite", False),
            table.get("zip", False),
            "slices" in table,
        )
        if archive.machine and [each.folder for each in libraries] != [LIBRARY_FOLDER]:
            raise KitError(f"{name}: a program runs with the libraries of one target and one build")
        if archive.suite and not archive.machine:
            raise KitError(f"{name}: the conformance suite needs a machine")
        if archive.system is None and len(archive.triples) > 1:
            raise KitError(f"{name}: an archive of several targets needs `system`")
        archives[name] = archive
    return archives


def read_memory(text: str) -> Memory:
    """Reads the table `memory` of the text of release.toml."""
    table = tomllib.loads(text)["memory"]
    devices = [Device(each["name"], each["limits"], each["default_receive_limit"]) for each in table["device"]]
    return Memory(table["target"], tuple(devices))


def job_lists(archives: dict[str, Archive]) -> dict[str, list[dict[str, Any]]]:
    """The archives of each job of the workflow: those that are built, run a program, run the suite, and hold
    an XCFramework."""
    return {
        "archives": [{"archive": each.name, "device": each.device} for each in archives.values()],
        "programs": [{"archive": each.name, "machine": each.machine} for each in archives.values() if each.machine],
        "suites": [{"archive": each.name, "machine": each.machine} for each in archives.values() if each.suite],
        "frameworks": [{"archive": each.name} for each in archives.values() if each.framework],
    }


def archive_name(archive: Archive, version: str) -> str:
    """The name of the file of an archive, without its suffix, and of the folder in it."""
    return f"{PROJECT}-{version}-{archive.name}"


def library_name(triple: str, crate: str) -> str:
    """The name of the file of a static library on a target."""
    return f"{crate}.lib" if WINDOWS in triple else f"lib{crate}.a"


def processor(triple: str) -> str:
    """The name that Apple gives the processor of a target."""
    return PROCESSORS[triple.split("-", maxsplit=1)[0]]


def slice_name(platform: str, triples: Iterable[str], *, simulator: bool) -> str:
    """The name that Xcode gives a library of an XCFramework: the platform, its processors, and the simulator."""
    processors = "_".join(sorted(processor(triple) for triple in triples))
    return f"{platform}-{processors}{'-' + SIMULATOR if simulator else ''}"


def library_rows(archive: Archive) -> list[str]:
    """The rows of the README that name the libraries of an archive."""
    if archive.framework:
        slices = ", ".join(f"`{each.folder}`" for each in archive.libraries)
        return [
            f"| `{FRAMEWORKS[crate]}{FRAMEWORK_SUFFIX}` | {description}, as an XCFramework with the libraries {slices}:"
            f" {BUILDS[archive.libraries[0].build]} |"
            for crate, description in DESCRIPTIONS.items()
        ]
    several = len(archive.triples) > 1
    return [
        f"| `{each.folder}/{library_name(each.triples[0], crate)}` | {description}"
        f"{f', for `{each.triples[0]}`' if several else ''}: {BUILDS[each.build]} |"
        for each in archive.libraries
        for crate, description in DESCRIPTIONS.items()
    ]


def limit_on(config: measure_library.Config, limits: dict[str, dict[str, int]], triple: str, build: str) -> int:
    """What `limits`, one of the tables of measurements.toml, allows a build of a target."""
    for target in config.targets.values():
        limit = limits.get(target.name, {}).get(build)
        if target.triple == triple and limit is not None:
            return limit
    raise KitError(f"{triple}, {build}: {measure_library.CONFIG.name} sets no limit for the stack or the flash")


def memory_text(archive: Archive, memory: Memory, config: measure_library.Config, counted: Counted) -> str:
    """The part of the README about the memory of a device, from the bytes counted for each device and build;
    empty for an archive with an operating system."""
    if not archive.device:
        return ""
    names = " | ".join(device.name for device in memory.devices)
    rows = [
        f"| Libraries | Flash, at most | Stack of a call, at most | {names} |",
        f"| --- | --- | --- |{' --- |' * len(memory.devices)}",
    ]
    for each in archive.libraries:
        cores = " | ".join(str(counted[device.name, each.build]) for device in memory.devices)
        flash = limit_on(config, config.flash_limits, each.triples[0], each.build)
        stack = limit_on(config, config.limits, each.triples[0], each.build)
        rows.append(f"| `{each.folder}` | {flash} | {stack} | {cores} |")
    devices = [
        f"{device.name}: "
        + ", ".join(f"`{name}` {value}" for name, value in device.limits.items() if value)
        + f", `default_receive_limit` {device.default_receive_limit}; every other limit 0."
        for device in memory.devices
    ]
    return MEMORY.format(table="\n".join(rows), devices="\n\n".join(devices))


def readme_text(archive: Archive, system: str, version: str, counted: Counted) -> str:
    """The README of an archive; `counted` is the memory of the core, for an archive for microcontrollers."""
    interfaces = release_notes.read_versions()
    config = measure_library.read_config(measure_library.CONFIG.read_text(encoding="utf-8"))
    triples = archive.triples
    if archive.device:
        kind = "device"
    elif archive.framework:
        kind = "framework"
    elif len(triples) > 1:
        kind = "folders"
    else:
        kind = "windows" if WINDOWS in triples[0] else "unix"
    return README.read_text(encoding="utf-8").format(
        version=version,
        system=system,
        targets=("target " if len(triples) == 1 else "targets ") + ", ".join(f"`{triple}`" for triple in triples),
        api_version=interfaces.bus,
        protocols_version=interfaces.protocols,
        format_version=interfaces.message_format,
        libraries="\n".join(library_rows(archive)),
        use=USE[kind],
        memory=memory_text(archive, read_memory(TARGETS.read_text(encoding="utf-8")), config, counted),
        repository=release_notes.REPOSITORY,
    )


def commit_time() -> int:
    """The time of the commit, in seconds since 1970."""
    return int(reproducible_build.run(["git", "log", "-1", "--format=%ct"], ROOT))


def dependencies(triple: str, build: measure_library.Build) -> tuple[list[dict[str, Any]], bool]:
    """The packages from outside the repository that Cargo builds into the libraries of a build for a target,
    and whether the build holds the library in C."""
    command = ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", triple]
    metadata = json.loads(reproducible_build.run(command, ROOT))
    # `cargo metadata` resolves the features of the whole workspace; `cargo tree` knows those of one build.
    tree = ["cargo", "tree", "--locked", "--package", LIBRARY_PACKAGE, "--target", triple, *build.cargo_arguments]
    listed = reproducible_build.run(
        [*tree, "--edges", "normal,no-proc-macro", "--prefix", "none"], ROOT, {"RUSTFLAGS": " ".join(build.rustflags)}
    )
    used = {tuple(line.split()[:2]) for line in listed.splitlines() if line}
    packages = [
        each for each in metadata["packages"] if each["source"] and (each["name"], f"v{each['version']}") in used
    ]
    return packages, any(name == C_LIBRARY_PACKAGE for name, _ in used)


def archive_dependencies(
    archive: Archive, builds: dict[str, measure_library.Build]
) -> tuple[list[dict[str, Any]], bool]:
    """The same for every library of an archive together."""
    packages: dict[tuple[str, str], dict[str, Any]] = {}
    holds_c_library = False
    for triple, build in dict.fromkeys((triple, each.build) for each in archive.libraries for triple in each.triples):
        found, with_c_library = dependencies(triple, builds[build])
        packages |= {(each["name"], each["version"]): each for each in found}
        holds_c_library = holds_c_library or with_c_library
    return [packages[key] for key in sorted(packages)], holds_c_library


def license_files(package: dict[str, Any]) -> list[Path]:
    """The files of a package that hold the text of its license."""
    folder = Path(package["manifest_path"]).parent
    files = sorted(file for file in folder.iterdir() if file.is_file() and file.name.upper().startswith(LICENSE_NAMES))
    if not files:
        raise KitError(f"{package['name']} {package['version']}: no file with the text of its license")
    return files


def licenses_text(packages: list[dict[str, Any]], *, holds_c_library: bool) -> str:
    """The licenses of the packages in the libraries, each with its texts, of the library in C if a build holds
    it, and of the library of Rust itself."""
    parts = ["The static libraries of this archive hold the crates below and a part of the library of Rust.\n"]
    for package in packages:
        title = f"{package['name']} {package['version']}: {package['license']}\n{package['repository'] or ''}".strip()
        texts = [file.read_text(encoding="utf-8").strip() for file in license_files(package)]
        parts.append("\n\n".join([f"{RULE}\n{title}\n{RULE}", *texts]) + "\n")
    if holds_c_library:
        text = C_LIBRARY_LICENSE.read_text(encoding="utf-8").strip()
        parts.append("\n\n".join([f"{RULE}\n{C_LIBRARY_TITLE}\n{RULE}", text]) + "\n")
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


def universal_library(libraries: list[tuple[str, bytes]]) -> bytes:
    """One universal library of the libraries of several processors, each with the name Apple gives its
    processor, as `lipo -create` makes it."""
    alignment = 1 << UNIVERSAL_ALIGNMENT_BITS
    offset = UNIVERSAL_HEADER.size + UNIVERSAL_ENTRY.size * len(libraries)
    entries, body = [], bytearray()
    for name, data in libraries:
        padding = -(offset + len(body)) % alignment
        body += bytes(padding)
        entries.append(
            UNIVERSAL_ENTRY.pack(*PROCESSOR_TYPES[name], offset + len(body), len(data), UNIVERSAL_ALIGNMENT_BITS)
        )
        body += data
    return UNIVERSAL_HEADER.pack(UNIVERSAL_MAGIC, len(libraries)) + b"".join(entries) + bytes(body)


def framework_files(archive: Archive, built: dict[tuple[str, str], dict[str, bytes]]) -> dict[str, bytes]:
    """The files of the XCFrameworks of an archive, one for each library: `built` holds the libraries by target
    and build."""
    files: dict[str, bytes] = {}
    for crate, name in FRAMEWORKS.items():
        folder = f"{name}{FRAMEWORK_SUFFIX}"
        headers = HEADERS[: list(FRAMEWORKS).index(crate) + 1]
        entries = []
        for each in archive.libraries:
            file = library_name(each.triples[0], crate)
            thin = [(processor(triple), built[triple, each.build][file]) for triple in each.triples]
            files[f"{folder}/{each.folder}/{file}"] = thin[0][1] if len(thin) == 1 else universal_library(thin)
            files |= {f"{folder}/{each.folder}/Headers/{header.name}": header.read_bytes() for header in headers}
            platform, _, rest = each.folder.partition("-")
            simulator = rest.endswith(f"-{SIMULATOR}")
            if each.folder != slice_name(platform, each.triples, simulator=simulator):
                raise KitError(f"{archive.name}: {each.folder} is not the name Xcode gives these targets")
            entries.append(
                {
                    "BinaryPath": file,
                    "HeadersPath": "Headers",
                    "LibraryIdentifier": each.folder,
                    "LibraryPath": file,
                    "SupportedArchitectures": sorted(processor(triple) for triple in each.triples),
                    "SupportedPlatform": platform,
                    **({"SupportedPlatformVariant": SIMULATOR} if simulator else {}),
                }
            )
        description = {"AvailableLibraries": entries, "CFBundlePackageType": "XFWK", "XCFrameworkFormatVersion": "1.0"}
        files[f"{folder}/Info.plist"] = plistlib.dumps(description, sort_keys=True)
    return files


def pack(archive: Archive, folder: Path) -> Path:
    """Builds the libraries of an archive twice, compares the builds, and packs the archive."""
    platforms = {
        each.triple: each
        for each in build_platforms.read_platforms(build_platforms.PLATFORMS.read_text(encoding="utf-8"))
    }
    chosen = [platforms[triple] for triple in archive.triples]
    for preparation in build_platforms.prepare_commands(chosen):
        reproducible_build.run(preparation, ROOT)
    version = release_notes.release_version()
    builds = measure_library.read_config(measure_library.CONFIG.read_text(encoding="utf-8")).builds
    packages, holds_c_library = archive_dependencies(archive, builds)
    counted: Counted = {}
    if archive.device:
        counted = count_memory(read_memory(TARGETS.read_text(encoding="utf-8")), builds, archive.builds)
    files = {
        "README.md": readme_text(archive, archive.system or chosen[0].system, version, counted).encode(),
        "LICENSE": (ROOT / "LICENSE").read_bytes(),
        LICENSES: licenses_text(packages, holds_c_library=holds_c_library).encode(),
        **{f"include/{header.name}": header.read_bytes() for header in HEADERS},
    }
    built: dict[tuple[str, str], dict[str, bytes]] = {}
    with tempfile.TemporaryDirectory() as temporary:
        for triple, build in dict.fromkeys(
            (triple, each.build) for each in archive.libraries for triple in each.triples
        ):
            kept = Path(temporary, build, triple)
            if reproducible_build.check(platforms[triple], builds[build], kept):
                raise KitError(f"{triple}, {build}: two builds of one commit differ")
            libraries = sorted(kept.iterdir())
            check_functions(libraries)
            built[triple, build] = {file.name: file.read_bytes() for file in libraries}
    if archive.framework:
        files |= framework_files(archive, built)
    else:
        for each in archive.libraries:
            files |= {f"{each.folder}/{name}": data for name, data in built[each.triples[0], each.build].items()}
    name = archive_name(archive, version)
    folder.mkdir(parents=True, exist_ok=True)
    output = folder / f"{name}{'.zip' if archive.zip else '.tar.gz'}"
    (write_zip if archive.zip else write_tar)(
        output, {f"{name}/{path}": data for path, data in files.items()}, commit_time()
    )
    return output


def suite_of(build: measure_library.Build) -> str:
    """The number of the one cipher suite of a build, as its feature names it."""
    features = [feature for feature in build.cargo_arguments[-1].split(",") if feature.startswith(SUITE_FEATURE)]
    if len(features) != 1:
        raise KitError(f"{' '.join(build.cargo_arguments)}: not a build of one cipher suite")
    return features[0].removeprefix(SUITE_FEATURE)


def count_memory(memory: Memory, builds: dict[str, measure_library.Build], names: Iterable[str]) -> Counted:
    """Builds the library of the bus for the target of `memory` in each of the builds named, and runs the program
    that asks the core for its memory; gives the bytes by the name of the device and the build."""
    compiler, emulator = MEMORY_TOOLS[memory.triple]
    reproducible_build.run(["rustup", "target", "add", memory.triple], ROOT)
    counted = {}
    with tempfile.TemporaryDirectory() as temporary:
        for build in dict.fromkeys(names):
            command = ["cargo", "build", "--release", "--locked", "--package", BUS_PACKAGE, "--target", memory.triple]
            folder = Path(temporary, build)
            flags = {"RUSTFLAGS": " ".join(builds[build].rustflags)}
            reproducible_build.run([*command, *builds[build].cargo_arguments, "--target-dir", str(folder)], ROOT, flags)
            library = folder / memory.triple / "release" / library_name(memory.triple, BUS_PACKAGE.replace("-", "_"))
            program = folder / "core_memory"
            include = f"-I{HEADERS[0].parent}"
            reproducible_build.run(
                [compiler, "-std=c11", "-static", include, str(MEMORY_PROGRAM), str(library), "-o", str(program)], ROOT
            )
            for device in memory.devices:
                numbers = [suite_of(builds[build]), *device.limits.values(), device.default_receive_limit]
                printed = reproducible_build.run([emulator, str(program), *map(str, numbers)], ROOT)
                counted[device.name, build] = int(printed)
    return counted


def print_memory() -> int:
    """Counts the memory of the core for the builds of the archives for microcontrollers, and prints it."""
    memory = read_memory(TARGETS.read_text(encoding="utf-8"))
    builds = measure_library.read_config(measure_library.CONFIG.read_text(encoding="utf-8")).builds
    archives = read_archives(TARGETS.read_text(encoding="utf-8"))
    names = [build for archive in archives.values() if archive.device for build in archive.builds]
    for (device, build), count in count_memory(memory, builds, names).items():
        print(f"{device}, {build}: {count} bytes")
    return 0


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
    archives = read_archives(TARGETS.read_text(encoding="utf-8"))
    parser: Any = argparse.ArgumentParser(description="Builds the files of a release.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("archives")
    commands.add_parser("memory")
    archive = commands.add_parser("pack")
    archive.add_argument("archive", choices=sorted(archives), metavar="ARCHIVE")
    archive.add_argument("folder", type=Path)
    for name in ("source", "dependencies", "checksums"):
        commands.add_parser(name).add_argument("folder", type=Path)
    options = parser.parse_args(arguments)
    if options.command == "archives":
        for name, entries in job_lists(archives).items():
            print(f"{name}={json.dumps(entries)}")
        return 0
    if options.command == "memory":
        return print_memory()
    if options.command == "pack":
        written = pack(archives[options.archive], options.folder)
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

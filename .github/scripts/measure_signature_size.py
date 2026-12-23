#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Measures the flash memory that ML-DSA takes on a Cortex-M4F with two implementations in Rust and
with the C library mldsa-native, by the method that .github/scripts/measure_library.py sizes the
library with.

  measure_signature_size.py --clang CLANG --source FOLDER

CLANG and FOLDER are those of .github/scripts/measure_mldsa_native.py.

One way for all: the functions of one row are kept, the linker of Rust links them with everything they
need into an image of its own and drops every section that nothing refers to. Counted is what stands in
flash: the code, the constants and the initial values of variables; the tables for unwinding are not,
for a firmware drops them. The copying of memory and the long division come from the compiler's runtime
of Rust in every image and are counted. Two sizes do not add up: parts that both images need, such as
SHAKE, stand in each.

Every implementation does the same work: it checks a signature of a message with a context, and in the
second column also makes the key pair from its seed and signs with randomness that it is given. The
first table is built with the optimization level of the release profile of the library, 3, the second
for size, level "s". Overflow checks are on in Rust, as in the library.
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

import measure_library as method
import measure_mldsa_native as mldsa_native
import measure_signature_stack as signature_stack

IMPLEMENTATIONS = ["ml-dsa", "libcrux-ml-dsa"]
ARCHIVE = "libsignature_stack.a"
ALL_SETS = signature_stack.MANIFEST.parent / "src" / "mldsa_native_all.c"
# The caller of the library gives all randomness.
WITHOUT_RANDOMNESS = "-DMLD_CONFIG_NO_RANDOMIZED_API"

LEVELS = ["3", "s"]
RUST_LEVEL = "CARGO_PROFILE_RELEASE_OPT_LEVEL"

RUST_VERIFY = ["probe_verify_{}"]
RUST_ALL = [*RUST_VERIFY, "probe_sign_{}"]
C_PREFIX = "PQCP_MLDSA_NATIVE_MLDSA{}_"
C_VERIFY = [f"{C_PREFIX}verify"]
C_ALL = [*C_VERIFY, f"{C_PREFIX}keypair_internal", f"{C_PREFIX}signature_internal"]


def rows_of_sets() -> list[tuple[str, list[int]]]:
    """The parameter sets of every row: each alone, then all in one image."""
    sets = mldsa_native.PARAMETER_SETS
    return [*((str(parameter_set), [parameter_set]) for parameter_set in sets), ("all three", sets)]


def size_of(inputs: list[Path], functions: list[str], sets: list[int], image: Path) -> method.Size:
    """Links the functions, named for every one of `sets`, into `image` and returns its size."""
    kept = [f"--undefined={function.format(parameter_set)}" for parameter_set in sets for function in functions]
    options = ["-flavor", "gnu", "--gc-sections", "--entry=0", *kept]
    method.run([str(method.linker()), *options, *map(str, inputs), "-o", str(image)])
    linked = method.elf_object.ElfObject.read(image)
    present = {symbol.name for symbol in linked.symbols()}
    missing = [name for name in (option.removeprefix("--undefined=") for option in kept) if name not in present]
    if missing:
        raise method.MeasureError(f"{image.name} holds no {', '.join(missing)}")
    return method.size_of_image(linked)


def compile_library(clang: str, source: Path, level: str, name: str, options: list[str], unit: Path) -> Path:
    """The object file of the C library."""
    folder = method.OUTPUT / "signature-size-c"
    folder.mkdir(parents=True, exist_ok=True)
    compiled = folder / f"{name}.o"
    flags = [*mldsa_native.FLAGS, f"-O{level}", WITHOUT_RANDOMNESS, *options, "-I", str(source)]
    method.run([clang, *flags, str(unit), "-c", "-o", str(compiled)])
    return compiled


def row(name: str, sets: str, verify: method.Size, everything: method.Size) -> str:
    """One line of the table."""
    parts = f"{everything.code} + {everything.constants} + {everything.initialized_data}"
    return f"{name:<26} {sets:<10} {verify.flash():>12} {everything.flash():>12}   {parts}"


def measure_rust(target: method.Target, implementation: str, level: str) -> tuple[list[str], Path]:
    """The rows of one implementation in Rust, and the archive that it was built to."""
    arguments = ["--manifest-path", str(signature_stack.MANIFEST), "--features", implementation]
    folder = method.OUTPUT / f"signature-size-{implementation}-{level}"
    archive = method.build_library(target, arguments, folder, {RUST_LEVEL: level}) / ARCHIVE
    rows = []
    for label, sets in rows_of_sets():
        verify = size_of([archive], RUST_VERIFY, sets, folder / "verify.elf")
        everything = size_of([archive], RUST_ALL, sets, folder / "all.elf")
        rows.append(row(implementation, label, verify, everything))
    return rows, archive


def measure_c(clang: str, source: Path, level: str, archive: Path) -> list[str]:
    """The rows of the C library; the compiler's runtime comes from `archive`."""
    rows = []
    for number, (variant, options) in enumerate(mldsa_native.VARIANTS.items()):
        for label, sets in rows_of_sets():
            name = f"mldsa-native-{level}-{number}-{label.replace(' ', '-')}"
            if len(sets) == 1:
                unit = source / mldsa_native.SINGLE_UNIT
                defined = [f"-DMLD_CONFIG_PARAMETER_SET={sets[0]}", *options]
            else:
                unit = ALL_SETS
                defined = options
            compiled = compile_library(clang, source, level, name, defined, unit)
            inputs = [compiled, archive]
            verify = size_of(inputs, C_VERIFY, sets, compiled.with_suffix(".verify.elf"))
            everything = size_of(inputs, C_ALL, sets, compiled.with_suffix(".all.elf"))
            rows.append(row(f"mldsa-native, {variant}", label, verify, everything))
    return rows


def main() -> int:
    """Measures every implementation at both levels."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--source", required=True, type=Path)
    arguments = parser.parse_args()
    source = arguments.source.resolve()
    config = method.read_config(method.CONFIG.read_text(encoding="utf-8"))
    target = config.targets[mldsa_native.TARGET]
    method.LIBRARY_CRATE = signature_stack.CRATE
    shutil.rmtree(method.OUTPUT / "signature-size-c", ignore_errors=True)
    rows: dict[str, list[str]] = {}
    try:
        mldsa_native.check_source(source)
        for level in LEVELS:
            rows[level] = []
            archives = []
            for implementation in IMPLEMENTATIONS:
                measured, archive = measure_rust(target, implementation, level)
                rows[level].extend(measured)
                archives.append(archive)
            rows[level].extend(measure_c(arguments.clang, source, level, archives[0]))
    except (method.MeasureError, method.elf_object.ElfError) as error:
        print(f"measure_signature_size: {type(error).__name__}: {error}")
        return method.EXIT_FAILED
    print(f"Flash memory in bytes, ML-DSA alone in an image, {target.name} ({target.triple}).")
    print("Method: the linker of Rust links the functions with all they need and drops unused sections;")
    print("counted are the code, the constants and the initial values of variables.")
    for level in LEVELS:
        print(f"\nOptimization level {level}:")
        heading = f"{'implementation':<26} {'ML-DSA':<10} {'check only':>12} {'key and sign':>12}"
        print(f"{heading}   of it code + constants + data")
        print("\n".join(rows[level]))
    return method.EXIT_PASSED


if __name__ == "__main__":
    sys.exit(main())

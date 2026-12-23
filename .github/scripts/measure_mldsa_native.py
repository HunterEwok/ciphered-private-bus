#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Measures the stack that the C library mldsa-native takes to check and to make an ML-DSA signature
on a Cortex-M4F, by the method of .github/scripts/measure_library.py.

  measure_mldsa_native.py --clang CLANG --source FOLDER

CLANG is the compiler, FOLDER the directory mldsa/ of the release named below. The files are compared
with the sum of that release and compiled as they are: portable C, without the parts written in
assembly for some processors. Every parameter set is built twice, as the library comes and with its
option for less memory, MLD_CONFIG_REDUCE_RAM.

The key and the message representative (mu) are given to the functions ready, and nothing here makes
them. The function that makes the key pair from its seed is measured apart: a device that keeps only
the seed calls it before it signs, and the stack of one is free before the other begins.

Clang writes the same representation (LLVM IR) and the same sections of frame sizes as the compiler
of Rust, so the same graph is built from them. The functions that copy and fill memory are those of
the compiler's runtime of Rust; they come from a build of the crate signature-stack. The device's own
source of randomness is not counted; the output names it where it is called.

Prints the deepest path of every function, then a table of all results. No limit is judged. A number
with "or more" beside it has something that the graph does not know; it is named above it.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
from dataclasses import replace
from pathlib import Path

import measure_library as method
import measure_signature_stack as signature_stack

TARGET = "cortex-m4f"
RELEASE = "v2.0.0"
SUM_OF_RELEASE = "eaacdef995a0dc56775355eab30e75a269f2d5fcd957ccb9233aca7c0481b495"
SINGLE_UNIT = "mldsa_native.c"
# The library takes the 32 random bytes of a signature from this function of the device.
RANDOMNESS = "randombytes"
SHIM = signature_stack.MANIFEST.parent / "include"
# The implementation whose build gives the compiler's runtime.
RUNTIME_FROM = "ml-dsa"

PARAMETER_SETS = [44, 65, 87]
FUNCTIONS = ["verify_extmu", "signature_extmu", "keypair_internal"]
VARIANTS = {"as it comes": [], "less memory": ["-DMLD_CONFIG_REDUCE_RAM"]}
# The level of the release profile of the library.
OPTIMIZATION = "-O3"
FLAGS = [
    "--target=thumbv7em-none-eabihf",
    "-mcpu=cortex-m4",
    "-std=c99",
    "-ffunction-sections",
    "-fdata-sections",
    "-fstack-size-section",
    "-nostdlibinc",
    "-isystem",
    str(SHIM),
    # Functions that the interface does not name stay inside.
    "-DMLD_CONFIG_INTERNAL_API_QUALIFIER=static",
]


def sum_of(folder: Path) -> str:
    """One sum of the names and contents of all files below `folder`."""
    whole = hashlib.sha256()
    for path in sorted(folder.rglob("*"), key=lambda path: path.relative_to(folder).as_posix()):
        if path.is_file():
            name = path.relative_to(folder).as_posix()
            whole.update(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}\n".encode())
    return whole.hexdigest()


def check_source(source: Path) -> None:
    """Refuses a folder that is not mldsa/ of the release."""
    if sum_of(source) != SUM_OF_RELEASE:
        raise method.MeasureError(f"{source} is not mldsa/ of {RELEASE}: its sum is {sum_of(source)}")


def runtime_modules(target: method.Target) -> dict[str, method.CompiledModule]:
    """The modules of the compiler's runtime for `target`, built with the frame sizes."""
    arguments = ["-Z", "build-std=core", "--manifest-path", str(signature_stack.MANIFEST), "--features", RUNTIME_FROM]
    folder = method.OUTPUT / f"mldsa-native-{target.name}-runtime"
    built = method.build_library(target, arguments, folder, signature_stack.ENVIRONMENT)
    return {name: module for name, module in method.read_modules(built, target).items() if module.is_runtime()}


def compile_library(clang: str, source: Path, name: str, options: list[str]) -> Path:
    """Writes the representation and the object file of the whole library to an empty folder."""
    folder = method.OUTPUT / name
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    command = [clang, *FLAGS, OPTIMIZATION, *options, "-I", str(source), str(source / SINGLE_UNIT), "-o"]
    method.run([*command, str(folder / f"{name}.ll"), "-S", "-emit-llvm"])
    method.run([*command, str(folder / f"{name}.o"), "-c"])
    return folder


def read_library(folder: Path, name: str, target: method.Target) -> method.CompiledModule:
    """The one module that `compile_library` wrote."""
    code = method.ir.read_module((folder / f"{name}.ll").read_text(encoding="utf-8"), target.pointer_bytes)
    frames = method.elf_object.ElfObject.read(folder / f"{name}.o").stack_frames()
    if not frames:
        raise method.MeasureError(f"{name}.o holds no sizes of frames")
    return method.CompiledModule(name, code, frames)


def main() -> int:
    """Measures every parameter set in every variant."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--source", required=True, type=Path)
    arguments = parser.parse_args()
    source = arguments.source.resolve()
    config = method.read_config(method.CONFIG.read_text(encoding="utf-8"))
    target = replace(config.targets[TARGET], outside_functions=frozenset({RANDOMNESS}))
    method.LIBRARY_CRATE = signature_stack.CRATE
    print(method.run([arguments.clang, "--version"]))
    rows = []
    try:
        check_source(source)
        runtime = runtime_modules(target)
        for number, (variant, options) in enumerate(VARIANTS.items()):
            for parameter_set in PARAMETER_SETS:
                name = f"mldsa-native-{parameter_set}-{number}"
                defined = [f"-DMLD_CONFIG_PARAMETER_SET={parameter_set}", *options]
                folder = compile_library(arguments.clang, source, name, defined)
                modules = {**runtime, name: read_library(folder, name, target)}
                for function in FUNCTIONS:
                    symbol = f"PQCP_MLDSA_NATIVE_MLDSA{parameter_set}_{function}"
                    graph = method.CallGraph(modules, target)
                    result = method.measure_stack(graph, [symbol], config.activations)
                    print(f"\n{variant}, {symbol}:")
                    print("\n".join([*result.lines, *(f"Not counted: {gap}" for gap in result.not_counted)]))
                    open_end = " or more" if result.not_counted else ""
                    label = f"ML-DSA-{parameter_set}"
                    rows.append(
                        f"{variant:<12} {label:<10} {function:<17} {result.depth_by_function[symbol]}{open_end}"
                    )
    except (method.MeasureError, method.ir.IrError, method.elf_object.ElfError) as error:
        print(f"measure_mldsa_native: {type(error).__name__}: {error}")
        return method.EXIT_FAILED
    print(f"\nDeepest stack in bytes, mldsa-native {RELEASE}, {TARGET}:")
    print("\n".join(rows))
    return method.EXIT_PASSED


if __name__ == "__main__":
    sys.exit(main())

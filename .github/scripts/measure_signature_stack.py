#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Measures the stack of one check and one making of an ML-DSA signature with every implementation of
probe/signature-stack, by the method of .github/scripts/measure_library.py.

  measure_signature_stack.py                                 every target and implementation
  measure_signature_stack.py --target cortex-m4f             one target of .github/measurements.toml
  measure_signature_stack.py --implementation fips204        one implementation

Prints the deepest path of every function, then a table of all results. No limit is judged. A number
with "or more" beside it has something that the graph does not know; it is named above the table.
"""

from __future__ import annotations

import argparse
import sys

import measure_library as method

MANIFEST = method.ROOT / "probe" / "signature-stack" / "Cargo.toml"
CRATE = "signature-stack"
IMPLEMENTATIONS = ["ml-dsa", "fips204", "libcrux-ml-dsa", "ml-dsa-lean", "quantaegis-ml-dsa"]
FUNCTIONS = ["probe_verify_44", "probe_verify_87", "probe_sign_44", "probe_sign_87"]
ENVIRONMENT = {"RUSTC_BOOTSTRAP": "1", "RUSTFLAGS": "-Z emit-stack-sizes --emit=llvm-ir,obj"}


def measure(config: method.Config, target: method.Target, implementation: str) -> list[str]:
    """Builds one implementation for `target` and returns the lines of the table for it."""
    arguments = ["-Z", "build-std=core", "--manifest-path", str(MANIFEST), "--features", implementation]
    folder = method.OUTPUT / f"signature-{target.name}-{implementation}"
    modules = method.read_modules(method.build_library(target, arguments, folder, ENVIRONMENT), target)
    rows = []
    for function in FUNCTIONS:
        result = method.measure_stack(method.CallGraph(modules, target), [function], config.activations)
        print(f"\n{target.name}, {implementation}, {function}:")
        print("\n".join(result.lines))
        print("\n".join(f"Not counted: {gap}" for gap in result.not_counted))
        open_end = " or more" if result.not_counted else ""
        rows.append(
            f"{target.name:<12} {implementation:<18} {function:<16} {result.depth_by_function[function]}{open_end}"
        )
    return rows


def main() -> int:
    """Measures what the arguments ask for."""
    config = method.read_config(method.CONFIG.read_text(encoding="utf-8"))
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", choices=config.targets, action="append")
    parser.add_argument("--implementation", choices=IMPLEMENTATIONS, action="append")
    arguments = parser.parse_args()
    method.LIBRARY_CRATE = CRATE
    rows = []
    failed = []
    for name in arguments.target or config.targets:
        for implementation in arguments.implementation or IMPLEMENTATIONS:
            try:
                rows.extend(measure(config, config.targets[name], implementation))
            except method.MeasureError as error:
                failed.append(f"{name}, {implementation}: {error}")
    print("\nDeepest stack in bytes:")
    print("\n".join(rows))
    for failure in failed:
        print(f"Not measured: {failure}")
    return method.EXIT_FAILED if failed else method.EXIT_PASSED


if __name__ == "__main__":
    sys.exit(main())

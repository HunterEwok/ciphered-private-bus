#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# The compiler of a library built with CPB_LIBRARY_BUILD=instrumented (tools/build_core_library.sh): Cargo calls it for the
# packages of the workspace alone (RUSTC_WORKSPACE_WRAPPER), as `tools/instrumented_rustc.sh RUSTC ARGUMENTS`. It makes the
# code of a library count which of its branches run, for libFuzzer. The packages it depends on, the cryptography among
# them, count nothing. Neither do build scripts and procedural macros, which are programs of the build: they
# would lack the functions of libFuzzer that the counting calls.

set -eu

for argument in "$@"; do
    case $argument in
        bin | proc-macro) exec "$@" ;;
    esac
done
# The flags that cargo-fuzz 0.13.2 gives, but for those that count comparisons: they would slow every run.
exec "$@" -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
    -Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table -Ccodegen-units=1

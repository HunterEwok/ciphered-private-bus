#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# Counts the lines of cpb and cpb-ffi that the conformance suite in tests/ reaches, and writes the
# share of each file to FOLDER/report.txt, and how often each line runs to FOLDER/lines.info, in the lcov format.
# The tests of the crates themselves are not run.
#
# The library is built as it is released, except that the crates of this repository count which of their
# lines run; the crates they depend on do not, so the suite takes no longer than on the released library.
#
# Usage: CPB_PYTHON=PYTHON sh .github/scripts/measure_suite_coverage.sh FOLDER
# CPB_PYTHON is the Python with the packages of tools/requirements.txt. It needs the component llvm-tools
# of the toolchain.
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: sh .github/scripts/measure_suite_coverage.sh FOLDER" >&2
    exit 2
fi
mkdir -p "$1/profiles"
folder=$(cd "$1" && pwd)
cd "$(dirname "$0")/../.."
sysroot=$(rustc --print sysroot)
host=$(rustc -vV | sed -n 's/^host: //p')
libraries=$sysroot/lib/rustlib/$host/lib
tools=$sysroot/lib/rustlib/$host/bin
# A few files that the test programs share and add up in, rather than one for each program.
export LLVM_PROFILE_FILE="$folder/profiles/%8m.profraw"

# Cargo runs the compiler through this for the crates of the repository alone.
wrapper=$folder/count-lines
# "$@" is for the wrapper to expand.
# shellcheck disable=SC2016
printf '#!/bin/sh\nexec "$@" -C instrument-coverage\n' >"$wrapper"
chmod +x "$wrapper"
RUSTC_WORKSPACE_WRAPPER=$wrapper cargo rustc --release --locked --package cpb-ffi --lib --all-features \
    --target-dir "$folder/target"

# The part of the compiler's runtime that writes the counts is not in a library without the standard
# library, and nothing in the library names it.
runtime=$(find "$libraries" -name 'libprofiler_builtins-*.rlib')
NATIVE_LIBRARIES="-Wl,--undefined=__llvm_profile_runtime $runtime" \
    sh tools/wrap_library.sh "$folder/target/release/libcpb_ffi.a" "$folder/library" cpb-sys

status=0
CPB_LIBRARY_DIR=$folder/library python3 tools/run_tests.py || status=$?

"$tools/llvm-profdata" merge --sparse --output "$folder/suite.profdata" "$folder/profiles"
"$tools/llvm-cov" report "$folder/library/libcpb.so" --instr-profile "$folder/suite.profdata" \
    --show-region-summary=false --show-branch-summary=false >"$folder/report.txt"
"$tools/llvm-cov" export "$folder/library/libcpb.so" --instr-profile "$folder/suite.profdata" \
    --format=lcov --skip-functions >"$folder/lines.info"
cat "$folder/report.txt"
exit "$status"

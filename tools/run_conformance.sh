#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# Runs the conformance suite against the library of one commit of the implementation and writes
# the results file: builds the library without showing its sources (tools/build_core_library.sh),
# checks that it exports every function of include/cpb.h, runs every test, those that wait for an
# implementation included, and writes RESULTS_FILE (tools/write_results.py). The long tests, whose
# names begin with long_, run only with CPB_CONFORMANCE_LONG=1. The captured devices run in the
# Python that CPB_PYTHON names, with the libraries of tools/requirements.txt installed. With
# CPB_CONFORMANCE_FILTER set, only the tests whose names contain it run, such as fuzz_ for a long run
# of the fuzzers.
#
#   sh tools/run_conformance.sh COMMIT RESULTS_FILE
#   CPB_CONFORMANCE_LONG=1 sh tools/run_conformance.sh COMMIT RESULTS_FILE
#   CPB_CONFORMANCE_FILTER=fuzz_ CPB_FUZZ_INPUTS=100000 sh tools/run_conformance.sh COMMIT RESULTS_FILE

set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: sh tools/run_conformance.sh COMMIT RESULTS_FILE" >&2
    exit 2
fi
commit=$1
results_file=$2
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
library=$work/library

if ! sh "$root/tools/build_core_library.sh" "$commit" "$library" >"$work/build.txt" 2>&1; then
    python3 "$root/tools/write_results.py" --commit "$commit" --output "$results_file" \
        --build-failure "$(cat "$work/build.txt")"
    exit 1
fi

python3 -c '
import sys, tomllib
with open(sys.argv[1], "rb") as handle:
    print("\n".join(function["name"] for function in tomllib.load(handle)["function"]))
' "$root/docs/spec/api.toml" | sort >"$work/declared.txt"
nm -D --defined-only "$library/libcpb.so" | awk '{print $NF}' | sort >"$work/exported.txt"
comm -23 "$work/declared.txt" "$work/exported.txt" >"$work/missing.txt"
if [ -s "$work/missing.txt" ]; then
    python3 "$root/tools/write_results.py" --commit "$commit" --output "$results_file" \
        --build-info "$library/build-info.txt" --missing-functions "$work/missing.txt"
    exit 1
fi

# The parts the build has, so that only a function of a part it leaves out may say so.
build_features=$(python3 -c '
import ctypes, sys
print(ctypes.CDLL(sys.argv[1]).cpb_build_features())
' "$library/libcpb.so")

# Without CPB_CONFORMANCE_LONG=1 the long tests are left out. The option --skip looks for its text
# anywhere in a name, so each long test is named whole: a test with "too_long_" in its name still runs.
set -- --include-ignored
if [ "${CPB_CONFORMANCE_LONG:-0}" != 1 ]; then
    (cd "$root/tests" && CPB_LIBRARY_DIR=$library cargo test --workspace -- --list) \
        >"$work/test-names.txt" 2>"$work/list-errors.txt" || true
    sed -n 's/^\(\(.*::\)\{0,1\}long_[^:]*\): test$/\1/p' "$work/test-names.txt" >"$work/long-tests.txt"
    while read -r long_test; do
        set -- "$@" --skip "$long_test"
    done <"$work/long-tests.txt"
fi
if [ -n "${CPB_CONFORMANCE_FILTER:-}" ]; then
    set -- "$@" "$CPB_CONFORMANCE_FILTER"
fi
status=0
(cd "$root/tests" && CPB_LIBRARY_DIR=$library CPB_RESULTS_LOG=$work/results.jsonl \
    cargo test --workspace --no-fail-fast -- "$@") \
    >"$work/test-output.txt" 2>&1 || status=$?
python3 "$root/tools/write_results.py" --commit "$commit" --output "$results_file" \
    --build-info "$library/build-info.txt" --results-log "$work/results.jsonl" --test-output "$work/test-output.txt" \
    --build-features "$build_features" --exit-status "$status" --test-filter "${CPB_CONFORMANCE_FILTER:-}"
exit "$status"

#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# Runs the conformance suite against the library of one commit of the implementation and writes
# the results file: builds the library without showing its sources (tools/build_core_library.sh),
# checks that it exports every function of include/cpb.h, runs every test, those that wait for an
# implementation included, several at once (tools/run_tests.py), and writes RESULTS_FILE
# (tools/write_results.py). Then it does the same with
# the library built without the part of the host (docs/spec/api.md, Section 2.7), as a device that never
# hosts has it, and writes the file beside RESULTS_FILE whose name ends with -without-host. The long
# tests, whose names begin with long_, run only with CPB_CONFORMANCE_LONG=1. The captured devices run in the
# Python that CPB_PYTHON names, with the libraries of tools/requirements.txt installed. With
# CPB_CONFORMANCE_FILTER set, only the tests whose names contain it run, such as fuzz_ for a long run
# of the fuzzers, and only with the whole library; CPB_FUZZ_INPUTS then says how many inputs they give and
# CPB_FUZZ_SEED which (tests/README.md). CPB_CONFORMANCE_JOBS says how many tests run at once;
# without it there is one for each processor.
#
#   sh tools/run_conformance.sh COMMIT RESULTS_FILE
#   CPB_CONFORMANCE_LONG=1 sh tools/run_conformance.sh COMMIT RESULTS_FILE
#   CPB_CONFORMANCE_FILTER=fuzz_ CPB_FUZZ_INPUTS=100000 sh tools/run_conformance.sh COMMIT RESULTS_FILE
#   CPB_CONFORMANCE_FILTER=fuzz_ CPB_FUZZ_INPUTS=20000 CPB_FUZZ_SEED=20261224 \
#       sh tools/run_conformance.sh COMMIT RESULTS_FILE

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
# CPB_BUILD_FEATURE_HOST of docs/spec/api.toml.
host_feature=1

# Fails the run of one library before any test: writes what is wrong into its results file.
report_failed_build() {
    python3 "$root/tools/write_results.py" --commit "$commit" --output "$1" --build-failure "$2"
}

# run_library RESULTS_FILE PART_LEFT_OUT: builds the library, without PART_LEFT_OUT unless that is
# empty, runs the tests against it and writes its results file. Its work is in a folder of its own.
run_library() (
    set -e
    results=$1
    part_left_out=$2
    folder=$work/${part_left_out:-whole}
    library=$folder/library
    mkdir -p "$folder"

    set -- "$commit" "$library"
    if [ -n "$part_left_out" ]; then
        set -- "$@" "$part_left_out"
    fi
    if ! sh "$root/tools/build_core_library.sh" "$@" >"$folder/build.txt" 2>&1; then
        report_failed_build "$results" "$(cat "$folder/build.txt")"
        exit 1
    fi

    python3 -c '
import sys, tomllib
with open(sys.argv[1], "rb") as handle:
    print("\n".join(function["name"] for function in tomllib.load(handle)["function"]))
' "$root/docs/spec/api.toml" | sort >"$folder/declared.txt"
    nm -D --defined-only "$library/libcpb.so" | awk '{print $NF}' | sort >"$folder/exported.txt"
    comm -23 "$folder/declared.txt" "$folder/exported.txt" >"$folder/missing.txt"
    if [ -s "$folder/missing.txt" ]; then
        python3 "$root/tools/write_results.py" --commit "$commit" --output "$results" \
            --build-info "$library/build-info.txt" --missing-functions "$folder/missing.txt"
        exit 1
    fi

    # The parts the build has, so that only a function of a part it leaves out may say so.
    build_features=$(python3 -c '
import ctypes, sys
print(ctypes.CDLL(sys.argv[1]).cpb_build_features())
' "$library/libcpb.so")
    if [ -n "$part_left_out" ] && [ "$((build_features & host_feature))" -ne 0 ]; then
        report_failed_build "$results" "cpb_build_features of the library built without the host names the host"
        exit 1
    fi

    # Every test has a process of its own, several at once; each appends whole lines to results.jsonl.
    set --
    if [ -n "${CPB_CONFORMANCE_JOBS:-}" ]; then
        set -- "$@" --jobs "$CPB_CONFORMANCE_JOBS"
    fi
    if [ "${CPB_CONFORMANCE_LONG:-0}" = 1 ]; then
        set -- "$@" --long
    fi
    if [ -n "${CPB_CONFORMANCE_FILTER:-}" ]; then
        set -- "$@" --filter "$CPB_CONFORMANCE_FILTER"
    fi
    status=0
    CPB_LIBRARY_DIR=$library CPB_RESULTS_LOG=$folder/results.jsonl \
        python3 "$root/tools/run_tests.py" "$@" >"$folder/test-output.txt" 2>&1 || status=$?
    python3 "$root/tools/write_results.py" --commit "$commit" --output "$results" \
        --build-info "$library/build-info.txt" --results-log "$folder/results.jsonl" \
        --test-output "$folder/test-output.txt" --build-features "$build_features" --exit-status "$status" \
        --test-filter "${CPB_CONFORMANCE_FILTER:-}"
    exit "$status"
)

# A command after || or in a condition would run with set -e off, so its status is taken apart.
set +e
run_library "$results_file" ""
status=$?
if [ -z "${CPB_CONFORMANCE_FILTER:-}" ]; then
    # Most tests stop here at the first function of the host, and the file lists them apart.
    run_library "${results_file%.md}-without-host.md" host
fi
exit "$status"

#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# Counts the lines of the crates that their tests reach and writes the reports that
# .github/scripts/check_coverage.py reads: FOLDER/crates.json and FOLDER/application-protocols-ffi.json.
#
# The tests of cpb-application-protocols-ffi are measured apart. They link cpb-ffi as it is released,
# whose exported functions have the same names as those in the tests of cpb-ffi itself but another
# build, and one report of both would count some of the functions of cpb-ffi wrongly. The tool then
# only warns of mismatched data; here such a warning fails the measurement.
#
# Usage: sh .github/scripts/measure_coverage.sh FOLDER
# It needs cargo-llvm-cov and the component llvm-tools of the toolchain.
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: sh .github/scripts/measure_coverage.sh FOLDER" >&2
    exit 2
fi
APART=cpb-application-protocols-ffi
mkdir -p "$1"
folder=$(cd "$1" && pwd)
cd "$(dirname "$0")/../.."

# measure NAME OPTIONS...: runs the tests that OPTIONS choose and writes the report NAME.json.
measure() {
    report=$folder/$1.json
    log=$folder/$1.log
    shift
    # A test program of an earlier measurement, left in the folder of the build, would be counted too.
    cargo llvm-cov clean --workspace
    status=0
    cargo llvm-cov "$@" --all-features --locked --json --summary-only --output-path "$report" >"$log" 2>&1 || status=$?
    cat "$log"
    if [ "$status" -ne 0 ]; then
        echo "error: the measurement ended with exit status $status" >&2
        exit 1
    fi
    if grep -q 'mismatched data' "$log"; then
        echo "error: functions of one name and different builds are in $report, so it counts them wrongly" >&2
        exit 1
    fi
}

measure crates --workspace --exclude "$APART"
measure application-protocols-ffi --package "$APART"

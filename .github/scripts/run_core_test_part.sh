#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# Runs one part of the tests of the core, so that several runners share those that take long:
#     run_core_test_part.sh PART/PARTS ARGUMENT_OF_CARGO_TEST...
# Part 1/2 takes the first, third, fifth ... test of the list that Cargo prints, part 2/2 the others: every
# test is in one part, a new one too. Part 1 also runs the tests in the documentation.
set -eu

part="${1%/*}"
parts="${1#*/}"
shift
if [ "$part" -lt 1 ] || [ "$part" -gt "$parts" ]; then
    echo "error: no part $part of $parts" >&2
    exit 1
fi

listing="$(cargo test --package ciphered-private-bus --lib "$@" -- --list --format terse)"
tests="$(printf '%s\n' "$listing" | sed -n 's/: test$//p')"
of_this_part="$(printf '%s\n' "$tests" | awk -v part="$part" -v parts="$parts" 'NR % parts == part % parts')"
if [ -z "$of_this_part" ]; then
    echo "error: part $part of $parts has no test" >&2
    exit 1
fi
echo "$(printf '%s\n' "$of_this_part" | wc -l) of $(printf '%s\n' "$tests" | wc -l) tests"
# The name of a test holds no space.
# shellcheck disable=SC2086
cargo test --package ciphered-private-bus --lib "$@" -- --exact $of_this_part
if [ "$part" -eq 1 ]; then
    cargo test --package ciphered-private-bus --doc "$@"
fi

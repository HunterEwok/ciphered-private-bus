#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# Compiles the compilation test of include/cpb.h (.github/api/cpb_header_test.c), built by
# check_api.py, with every C compiler found among cc, gcc and clang, as C11 with all warnings
# as errors, and includes the header from C++ with every C++ compiler found among c++, g++ and
# clang++. Fails if no C compiler is found.

set -eu

cd "$(dirname "$0")/../.."
test_file=.github/api/cpb_header_test.c
c_flags="-std=c11 -Wall -Wextra -Werror -pedantic -fsyntax-only -I include"
cxx_flags="-std=c++11 -Wall -Wextra -Werror -pedantic -fsyntax-only -I include -x c++"

compiled=0
for compiler in cc gcc clang; do
    if command -v "$compiler" >/dev/null 2>&1; then
        # shellcheck disable=SC2086 # the flags are words
        "$compiler" $c_flags "$test_file"
        echo "compile_header: $compiler compiled $test_file"
        compiled=$((compiled + 1))
    fi
done
for compiler in c++ g++ clang++; do
    if command -v "$compiler" >/dev/null 2>&1; then
        # shellcheck disable=SC2086 # the flags are words
        printf '#include "cpb.h"\n' | "$compiler" $cxx_flags -
        echo "compile_header: $compiler included include/cpb.h as C++"
    fi
done
if [ "$compiled" -eq 0 ]; then
    echo "compile_header: no C compiler found (cc, gcc or clang)" >&2
    exit 1
fi

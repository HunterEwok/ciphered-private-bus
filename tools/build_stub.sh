#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# Builds the stubs of include/cpb.h and include/cpb_application_protocols.h (tests/stub), which do
# nothing on the bus, as one library OUTPUT_FOLDER/libcpb.so, so that the simulator and the tests
# build and run while no implementation is given:
#
#   sh tools/build_stub.sh OUTPUT_FOLDER
#   cd tests && CPB_LIBRARY_DIR=OUTPUT_FOLDER cargo test --workspace
#
# With CPB_LIBRARY_BUILD=instrumented the stubs count which of their branches run, as a library for
# tools/run_guided_group.py does; that takes clang.

set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: sh tools/build_stub.sh OUTPUT_FOLDER" >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$1"
output=$(cd "$1" && pwd)
compiler=${CC:-cc}
counting=
undefined_symbols=
case ${CPB_LIBRARY_BUILD:-released} in
    released) ;;
    instrumented)
        compiler=clang
        counting=-fsanitize-coverage=inline-8bit-counters,pc-table
        # The functions of libFuzzer are in the program that loads the library.
        undefined_symbols=-Wl,-z,undefs
        ;;
    *) echo "CPB_LIBRARY_BUILD is released or instrumented for the stub" >&2; exit 2 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for stub in cpb_stub cpb_application_protocols_stub; do
    "$compiler" -std=c11 -Wall -Wextra -Werror -pedantic -fPIC ${counting:+"$counting"} -I"$root/include" \
        -c "$root/tests/stub/$stub.c" -o "$work/$stub.o"
done
ar rcs "$work/libcpb.a" "$work/cpb_stub.o" "$work/cpb_application_protocols_stub.o"
NATIVE_LIBRARIES=$undefined_symbols sh "$root/tools/wrap_library.sh" "$work/libcpb.a" "$output" cpb-application-protocols-sys

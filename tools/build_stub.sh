#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# Builds the stub of include/cpb.h (tests/stub/cpb_stub.c), which does nothing on the bus, as
# OUTPUT_FOLDER/libcpb.so, so that the simulator and the tests build and run while no
# implementation is given:
#
#   sh tools/build_stub.sh OUTPUT_FOLDER
#   cd tests && CPB_LIBRARY_DIR=OUTPUT_FOLDER cargo test --workspace

set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: sh tools/build_stub.sh OUTPUT_FOLDER" >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$1"
output=$(cd "$1" && pwd)
compiler=${CC:-cc}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

"$compiler" -std=c11 -Wall -Wextra -Werror -pedantic -fPIC -I"$root/include" \
    -c "$root/tests/stub/cpb_stub.c" -o "$work/cpb_stub.o"
ar rcs "$work/libcpb.a" "$work/cpb_stub.o"
sh "$root/tools/wrap_library.sh" "$work/libcpb.a" "$output"

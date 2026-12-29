#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# Makes a shared library libcpb.so of a static library of include/cpb.h, in which only the
# functions of the header are visible (tests/cpb-sys/exports.map). The conformance suite links the
# shared library, so that the runtime of the library, which may be Rust without the standard
# library, never meets the runtime of the suite in one link. The library calls its own functions,
# also when another library with the same names is in the program (-Bsymbolic).
#
#   sh tools/wrap_library.sh STATIC_LIBRARY OUTPUT_FOLDER [DECLARATIONS]
#
# DECLARATIONS is the crate of tests/ whose exports.map lists the functions: cpb-sys by default, or
# cpb-application-protocols-sys for a library of both headers of include/.
#
# NATIVE_LIBRARIES names the system libraries the static library needs besides the C library,
# such as "-lgcc_s -lutil" for a Rust library that uses the standard library; rustc lists them
# (--print native-static-libs).

set -eu

if [ "$#" -ne 2 ] && [ "$#" -ne 3 ]; then
    echo "usage: sh tools/wrap_library.sh STATIC_LIBRARY OUTPUT_FOLDER [DECLARATIONS]" >&2
    exit 2
fi
static_library=$1
output=$2
root=$(cd "$(dirname "$0")/.." && pwd)
compiler=${CC:-cc}

exports=$root/tests/${3:-cpb-sys}/exports.map
# The linker takes from the archive what the functions of the headers need, and nothing else, as it
# does for a C program that calls them.
undefined=$(sed -n 's/^ *\(cpb_[a-z0-9_]*\);$/-Wl,--undefined=\1/p' "$exports")

mkdir -p "$output"
# NATIVE_LIBRARIES and the list of functions are lists of linker options, split on purpose.
# shellcheck disable=SC2086
"$compiler" -shared -o "$output/libcpb.so" $undefined "$static_library" \
    -Wl,--version-script="$exports" -Wl,-Bsymbolic -Wl,-z,defs ${NATIVE_LIBRARIES:-} -lc
echo "wrote $output/libcpb.so"

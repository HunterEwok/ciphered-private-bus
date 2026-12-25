#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# Unpacks an archive of a release and runs, on this machine, a program in C with each of its libraries:
# the programs that the job "link from C" runs. The programs see nothing of the repository but their own
# source and the records of a group.
#
# Usage: sh .github/scripts/try_archive.sh ARCHIVE
# It needs Clang, which takes the same options on Linux, macOS and Windows; CC names another compiler.
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: sh .github/scripts/try_archive.sh ARCHIVE" >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/../.." && pwd)
compiler=${CC:-clang}
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT

# The options of a platform: Windows has a zip archive, other names of libraries, the runtime of Visual C++ as a
# library of its own, and warnings about the functions of standard C.
case $1 in
    *.zip)
        # The shell of Git for Windows has no unzip; Windows itself unpacks a zip archive.
        if command -v unzip > /dev/null; then
            unzip -q "$1" -d "$work"
        else
            powershell.exe -NoProfile -NonInteractive -Command \
                "Expand-Archive -LiteralPath '$(cygpath -w "$1")' -DestinationPath '$(cygpath -w "$work")'"
        fi
        prefix=
        suffix=.lib
        # Clang 20 names the static C runtime to the linker whatever the option says; -nostdlib stops that,
        # and the libraries and the program themselves name the dynamic one.
        set -- -fms-runtime-lib=dll -nostdlib -D_CRT_SECURE_NO_WARNINGS
        ;;
    *)
        tar -xzf "$1" -C "$work"
        prefix=lib
        suffix=.a
        set --
        ;;
esac
kit=$(echo "$work"/*)

for crate in cpb-ffi cpb-application-protocols-ffi; do
    library=$kit/lib/$prefix$(printf '%s' "$crate" | tr - _)$suffix
    "$compiler" -std=c11 -Wall -Wextra -Werror -pedantic "$@" -I "$kit/include" \
        "$root/crates/$crate/c/link_check.c" "$library" -o "$work/program.exe"
    "$work/program.exe" "$root/crates/cpb-ffi/testdata/group-of-four.bin"
    echo "$crate: a program in C runs with the library of the archive"
done

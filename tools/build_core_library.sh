#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# Builds the library of include/cpb.h of one commit of the implementation, without showing its
# sources: it fetches the commit into a temporary folder, builds the package cpb-ffi there with
# every feature of the package, so that the library has every cipher suite and every part of the
# interface the commit offers, keeps only the static library and deletes the folder. With
# PART_LEFT_OUT, a feature of the package such as host, the library is built without that part of the
# interface (docs/spec/api.md, Section 2.7) and with everything else. Nothing of the build's output is
# shown, since warnings and errors of a compiler quote source lines; a failed build gives only its
# exit status.
#
#   sh tools/build_core_library.sh COMMIT OUTPUT_FOLDER [PART_LEFT_OUT]
#   cd tests && CPB_LIBRARY_DIR=OUTPUT_FOLDER cargo test --workspace -- --include-ignored
#
# COMMIT is the full 40-digit name of the commit. OUTPUT_FOLDER receives libcpb.a, libcpb.so (see
# tools/wrap_library.sh) and build-info.txt: the commit, the compiler and the SHA-256 of each file.
# CPB_REPOSITORY names the repository to fetch from; by default, the remote "origin" of the
# repository this script is in.

set -eu

if [ "$#" -ne 2 ] && [ "$#" -ne 3 ]; then
    echo "usage: sh tools/build_core_library.sh COMMIT OUTPUT_FOLDER [PART_LEFT_OUT]" >&2
    exit 2
fi
commit=$1
part_left_out=${3:-}
case $commit in
    *[!0-9a-f]*) echo "COMMIT must be the full name of a commit, in lower-case hexadecimal digits" >&2; exit 2 ;;
esac
commit_name_digits=40
if [ "${#commit}" -ne "$commit_name_digits" ]; then
    echo "COMMIT must be the full name of a commit, $commit_name_digits hexadecimal digits" >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/.." && pwd)
repository=${CPB_REPOSITORY:-$(git -C "$root" remote get-url origin)}
mkdir -p "$2"
output=$(cd "$2" && pwd)
package=cpb-ffi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
checkout=$work/checkout
build_log=$work/build.log

git init --quiet "$checkout"
if ! git -C "$checkout" fetch --quiet --depth 1 "$repository" "$commit" 2>"$build_log"; then
    echo "cannot fetch $commit from the repository" >&2
    exit 1
fi
git -C "$checkout" -c advice.detachedHead=false checkout --quiet FETCH_HEAD
fetched=$(git -C "$checkout" rev-parse HEAD)
if [ "$fetched" != "$commit" ]; then
    echo "fetched $fetched, not $commit" >&2
    exit 1
fi

# The build runs in the checkout, so that its toolchain file and Cargo configuration apply; its
# output goes to the log, of which only the line that lists the system libraries is read.
status=0
if [ -z "$part_left_out" ]; then
    built_with=all
    set -- --all-features
else
    (cd "$checkout" && cargo metadata --no-deps --locked --format-version 1) >"$work/metadata.json" 2>"$build_log" ||
        status=$?
    if [ "$status" -ne 0 ]; then
        echo "cargo metadata at $commit failed with exit status $status; its output is not shown" >&2
        exit 1
    fi
    features=$(python3 "$root/tools/library_features.py" "$package" "$part_left_out" <"$work/metadata.json")
    built_with="all but $part_left_out"
    set -- --no-default-features --features "$features"
fi
(cd "$checkout" && cargo rustc --quiet --release --locked --package "$package" --lib "$@" \
    --target-dir "$work/target" -- --print native-static-libs) >"$build_log" 2>&1 || status=$?
if [ "$status" -ne 0 ]; then
    echo "the build of $package at $commit failed with exit status $status; its output is not shown" >&2
    exit 1
fi
libraries=$(find "$work/target/release" -maxdepth 1 -name 'lib*.a')
count=$(printf '%s\n' "$libraries" | grep -c . || true)
if [ "$count" -ne 1 ]; then
    echo "the build of $package left $count static libraries, not one" >&2
    exit 1
fi
native=$(sed -n 's/^.*native-static-libs: //p' "$build_log" | tail -n 1)
compiler=$(cd "$checkout" && rustc --version)

cp "$libraries" "$output/libcpb.a"
NATIVE_LIBRARIES=$native sh "$root/tools/wrap_library.sh" "$output/libcpb.a" "$output"
{
    echo "commit: $commit"
    echo "package: $package"
    echo "features: $built_with"
    echo "compiler: $compiler"
    echo "system libraries: $native"
    (cd "$output" && sha256sum libcpb.a libcpb.so)
} >"$output/build-info.txt"
echo "wrote $output/libcpb.a, libcpb.so and build-info.txt"

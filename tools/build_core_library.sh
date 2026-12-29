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
# exit status. With CPB_CONFORMANCE_SUITE=application-protocols it builds the package
# cpb-application-protocols-ffi in place of cpb-ffi: one library of both headers of include/.
#
# With CPB_LIBRARY_BUILD=sanitized it builds the library for tools/run_memory_checks.py: every access to memory is
# checked by AddressSanitizer, C code also for undefined behaviour, which ends the program at once, and Rust
# code keeps its debug assertions and checks of overflow. That takes clang and the nightly toolchain that
# CPB_SANITIZER_TOOLCHAIN names, "nightly" without it. A program that loads such a library has to be built with
# AddressSanitizer too. With CPB_LIBRARY_BUILD=unoptimized the compiler leaves the code of this repository's packages
# as it is written, for a checker that takes a decision of optimized code for one of the source, as Valgrind can; the
# packages they depend on, the cryptography among them, are optimized as in the released library, since such a checker
# is too slow for them otherwise. RUSTFLAGS reach every build: --cfg cpb_mldsa_backend="mldsa_native" chooses the
# other implementation of ML-DSA.
#
# CPB_LIBRARY_PROFILE names another Cargo profile than release, such as microcontroller, CPB_LIBRARY_FEATURES the
# features to build with in place of every one, separated by commas, and CPB_LIBRARY_TARGET another target of Rust
# than this computer, such as i686-unknown-linux-gnu, whose C compiler and libraries are those of cc -m32: a
# library as a device with little flash or with 32-bit addresses gets it, which this computer can run.
#
#   sh tools/build_core_library.sh COMMIT OUTPUT_FOLDER [PART_LEFT_OUT]
#   CPB_CONFORMANCE_SUITE=application-protocols sh tools/build_core_library.sh COMMIT OUTPUT_FOLDER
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
case ${CPB_CONFORMANCE_SUITE:-core} in
    core)
        package=cpb-ffi
        declarations=cpb-sys
        ;;
    application-protocols)
        package=cpb-application-protocols-ffi
        declarations=cpb-application-protocols-sys
        ;;
    *) echo "CPB_CONFORMANCE_SUITE is core or application-protocols" >&2; exit 2 ;;
esac
profile=${CPB_LIBRARY_PROFILE:-release}
chosen_features=${CPB_LIBRARY_FEATURES:-}
if [ -n "$chosen_features" ] && [ -n "$part_left_out" ]; then
    echo "PART_LEFT_OUT and CPB_LIBRARY_FEATURES both choose the features" >&2
    exit 2
fi
if [ "$profile" != release ] && [ "${CPB_LIBRARY_BUILD:-released}" != released ]; then
    echo "CPB_LIBRARY_BUILD=$CPB_LIBRARY_BUILD changes the profile release, not $profile" >&2
    exit 2
fi
target=${CPB_LIBRARY_TARGET:-}
compiler_flags=
if [ -n "$target" ]; then
    export CARGO_BUILD_TARGET="$target"
    case $target in
        i?86-*) compiler_flags=-m32 ;;
    esac
fi
undefined_symbols=
optimized_packages=
case ${CPB_LIBRARY_BUILD:-released} in
    released) ;;
    sanitized)
        RUSTUP_TOOLCHAIN=${CPB_SANITIZER_TOOLCHAIN:-nightly}
        export RUSTUP_TOOLCHAIN
        # With a target named, the build scripts are built without the sanitizer.
        target=$(rustc --print host-tuple)
        export CARGO_BUILD_TARGET="$target"
        export RUSTFLAGS="-Zsanitizer=address -Cforce-frame-pointers=yes ${RUSTFLAGS:-}"
        export CARGO_PROFILE_RELEASE_DEBUG=line-tables-only
        export CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true
        export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
        export CC=clang
        export CFLAGS="-fsanitize=address,undefined -fsanitize-trap=undefined -fno-omit-frame-pointer -g"
        # The functions of the sanitizer are in the program that loads the library.
        undefined_symbols=-Wl,-z,undefs
        ;;
    unoptimized)
        export CARGO_PROFILE_RELEASE_OPT_LEVEL=0
        export CARGO_PROFILE_RELEASE_LTO=off
        # Every package that is not of the workspace; no variable of the environment says it.
        optimized_packages='profile.release.package."*".opt-level=3'
        export CARGO_PROFILE_RELEASE_DEBUG=line-tables-only
        ;;
    *) echo "CPB_LIBRARY_BUILD is released, sanitized or unoptimized" >&2; exit 2 ;;
esac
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
# output goes to the log, of which only the line that lists the system libraries is read. Cargo writes the
# log without colours, whatever CARGO_TERM_COLOR says: the codes of a colour would end up in that line.
status=0
if [ -n "$chosen_features" ]; then
    built_with=$chosen_features
    set -- --no-default-features --features "$chosen_features"
elif [ -z "$part_left_out" ]; then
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
if [ -n "$optimized_packages" ]; then
    set -- "$@" --config "$optimized_packages"
fi
if [ "$profile" != release ]; then
    # A profile that optimizes the whole program at once does so only for a static library alone.
    set -- "$@" --crate-type staticlib
fi
(cd "$checkout" && cargo rustc --color never --quiet --profile "$profile" --locked --package "$package" --lib "$@" \
    --target-dir "$work/target" -- --print native-static-libs) >"$build_log" 2>&1 || status=$?
if [ "$status" -ne 0 ]; then
    echo "the build of $package at $commit failed with exit status $status; its output is not shown" >&2
    exit 1
fi
static_library=$work/target/${target:+$target/}$profile/lib$(printf '%s' "$package" | tr - _).a
if [ ! -f "$static_library" ]; then
    echo "the build of $package left no static library" >&2
    exit 1
fi
native=$(sed -n 's/^.*native-static-libs: //p' "$build_log" | tail -n 1)
compiler=$(cd "$checkout" && rustc --version)

cp "$static_library" "$output/libcpb.a"
NATIVE_LIBRARIES="$compiler_flags $native $undefined_symbols" sh "$root/tools/wrap_library.sh" "$output/libcpb.a" "$output" "$declarations"
{
    echo "commit: $commit"
    echo "package: $package"
    echo "features: $built_with"
    if [ "$profile" != release ]; then echo "profile: $profile"; fi
    if [ -n "$target" ]; then echo "target: $target"; fi
    echo "build: ${CPB_LIBRARY_BUILD:-released}${RUSTFLAGS:+, flags of the compiler: $RUSTFLAGS}"
    echo "compiler: $compiler"
    echo "system libraries: $native"
    (cd "$output" && sha256sum libcpb.a libcpb.so)
} >"$output/build-info.txt"
echo "wrote $output/libcpb.a, libcpb.so and build-info.txt"

#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# Unpacks an archive of a release that holds XCFrameworks and tries each on this Mac: the tools of Xcode read
# its description and find the processors of each library, and a program in C is linked with each library for
# its platform. The programs are those that the job "link from C" runs; here they are linked, not run.
#
# Usage: sh .github/scripts/try_framework.sh ARCHIVE
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: sh .github/scripts/try_framework.sh ARCHIVE" >&2
    exit 2
fi
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
unzip -q "$1" -d "$work"
kit=$(echo "$work"/*)

# Links the program of a crate with the library of a framework in a folder, for a processor and with the SDK
# of a platform.
link_with() {
    crate=$1
    folder=$2
    sdk=$3
    processor=$4
    library=$folder/lib$(printf '%s' "$crate" | tr - _).a
    lipo "$library" -verify_arch "$processor"
    xcrun --sdk "$sdk" clang -arch "$processor" -std=c11 -Wall -Wextra -Werror -pedantic -I "$folder/Headers" \
        "$root/crates/$crate/c/link_check.c" "$library" -o "$work/program"
    echo "$crate: a program in C links with the library of $(basename "$folder") for $processor"
}

for pair in cpb-ffi:CipheredPrivateBus cpb-application-protocols-ffi:CipheredPrivateBusProtocols; do
    crate=${pair%%:*}
    framework=$kit/${pair##*:}.xcframework
    plutil -lint "$framework/Info.plist"
    link_with "$crate" "$framework/ios-arm64" iphoneos arm64
    link_with "$crate" "$framework/ios-arm64_x86_64-simulator" iphonesimulator arm64
    link_with "$crate" "$framework/ios-arm64_x86_64-simulator" iphonesimulator x86_64
done

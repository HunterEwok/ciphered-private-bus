#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
#
# Fetches the vectors that the standards of the algorithms and Project Wycheproof publish, as
# sources.txt beside this script lists them, and checks the SHA-256 of each. The files go to the
# folder named by CPB_PUBLISHED_VECTORS, or to target/published-vectors at the root of the
# repository; none is changed and none goes into the repository. A file that is already there with
# its SHA-256 is kept. The tests that read them are built with the cfg `cpb_published_vectors`
# (README.md of the crate).
#
# Needs curl, unzip, and sha256sum or shasum.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
list="$here/sources.txt"
folder=${CPB_PUBLISHED_VECTORS:-"$here/../../../target/published-vectors"}
mkdir -p "$folder"

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d ' ' -f 1
    else
        shasum -a 256 "$1" | cut -d ' ' -f 1
    fi
}

grep -v -e '^#' -e '^$' "$list" | while read -r name sha256 kind first second; do
    target="$folder/$name"
    if [ -f "$target" ] && [ "$(sha256_of "$target")" = "$sha256" ]; then
        continue
    fi
    partial="$target.partial"
    case "$kind" in
        https://*)
            curl --fail --silent --show-error --location --retry 3 --output "$partial" "$kind"
            ;;
        member)
            unzip -p "$folder/$first" "$second" >"$partial"
            ;;
        *)
            echo "sources.txt: unknown source of $name: $kind" >&2
            exit 1
            ;;
    esac
    actual=$(sha256_of "$partial")
    if [ "$actual" != "$sha256" ]; then
        rm -f "$partial"
        echo "$name: SHA-256 $actual, sources.txt gives $sha256" >&2
        exit 1
    fi
    mv "$partial" "$target"
    echo "$name"
done

echo "The published vectors are in $folder."

#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# Installs the Rust compiler for processors of the family Xtensa, which the compiler of
# rust-toolchain.toml does not know, and names it `xtensa` for rustup: cargo +xtensa build ...
# Espressif publishes it (https://github.com/esp-rs/rust-build); the archives are compared with the
# hashes below. For Linux on x86-64.
#
# Usage: install_xtensa_toolchain.sh [FOLDER]   (default: ~/.local/share/xtensa-toolchain)

set -eu

version=1.99.0.0
compiler_sha256=b11376cf28b43ad31bd264de6987f6f50b8008824dcb12e6a7212331da5a8ed7
source_sha256=31cee3ac662c026437c895846cb093b5d8438c13aa6c5f8d561e22bf7f8be543
host=x86_64-unknown-linux-gnu
base="https://github.com/esp-rs/rust-build/releases/download/v$version"

folder=${1:-"$HOME/.local/share/xtensa-toolchain"}
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT

# fetch NAME SHA256: downloads an archive of the release and unpacks it if its hash is the expected one.
fetch() {
    curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 3 \
        --output "$work/$1" "$base/$1"
    echo "$2  $work/$1" | sha256sum --check --quiet
    tar -xf "$work/$1" -C "$work"
}

fetch "rust-$version-$host.tar.xz" "$compiler_sha256"
fetch "rust-src-$version.tar.xz" "$source_sha256"

mkdir -p "$folder"
"$work/rust-nightly-$host/install.sh" --destdir="$folder" --prefix= --disable-ldconfig \
    --without=rust-docs-json-preview,rust-docs
"$work/rust-src-nightly/install.sh" --destdir="$folder" --prefix= --disable-ldconfig
rustup toolchain link xtensa "$folder"
rustc +xtensa --version

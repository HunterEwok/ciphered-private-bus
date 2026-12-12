#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# Installs the pinned Vale release from source with the Go toolchain. Go verifies every
# downloaded module against the public checksum database (sum.golang.org), so the build
# is the published release. The executable goes to $GOBIN, or to ~/.local/bin if unset.
set -eu

VALE_VERSION=3.31.0

: "${GOBIN:=$HOME/.local/bin}"
export GOBIN
# Vale needs a newer Go than some systems have; Go downloads and verifies that toolchain.
export GOTOOLCHAIN=auto
export GOFLAGS=-trimpath

go install -ldflags "-X main.version=$VALE_VERSION" "github.com/vale-cli/vale/v3/cmd/vale@v$VALE_VERSION"
"$GOBIN/vale" --version

#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# Installs the linters that .github/scripts/lint.sh runs, at the versions CI uses, and links
# their executables into ~/.local/bin (or $LINT_BIN). Every download is checked against a
# published hash:
#   python  Ruff, flake8 with wemake-python-styleguide (and Pyflakes, which flake8 brings), typos
#           and ShellCheck from PyPI, pinned with hashes in .github/lint/requirements.txt
#   node    markdownlint-cli2 from npm, pinned with integrity hashes in
#           .github/lint/package-lock.json
#   go      actionlint and editorconfig-checker, built from source; Go checks every module
#           against the public checksum database (sum.golang.org)
#   lychee  lychee, built from crates.io with the lock file it is published with; Cargo checks
#           every crate against the checksum in the crates.io index
#
# Usage: sh .github/scripts/install_lint_tools.sh [python] [node] [go] [lychee]   (all if none)
set -eu

ACTIONLINT_VERSION=1.7.12
EDITORCONFIG_CHECKER_VERSION=3.11.3
LYCHEE_VERSION=0.24.2

ROOT=$(git rev-parse --show-toplevel)
: "${LINT_HOME:=$HOME/.local/share/repository-lint}"
: "${LINT_BIN:=$HOME/.local/bin}"
mkdir -p "$LINT_HOME" "$LINT_BIN"

install_python() {
    python3 -m venv "$LINT_HOME/venv"
    "$LINT_HOME/venv/bin/pip" install --quiet --disable-pip-version-check --require-hashes --no-deps --only-binary :all: \
        -r "$ROOT/.github/lint/requirements.txt"
    for tool in ruff flake8 pyflakes typos shellcheck; do
        ln -sf "$LINT_HOME/venv/bin/$tool" "$LINT_BIN/$tool"
    done
}

install_node() {
    mkdir -p "$LINT_HOME/npm"
    cp "$ROOT/.github/lint/package.json" "$ROOT/.github/lint/package-lock.json" "$LINT_HOME/npm/"
    npm ci --ignore-scripts --no-audit --no-fund --prefix "$LINT_HOME/npm"
    ln -sf "$LINT_HOME/npm/node_modules/.bin/markdownlint-cli2" "$LINT_BIN/markdownlint-cli2"
}

install_go() {
    GOBIN=$LINT_BIN GOTOOLCHAIN=auto GOFLAGS=-trimpath \
        go install "github.com/rhysd/actionlint/cmd/actionlint@v$ACTIONLINT_VERSION"
    GOBIN=$LINT_BIN GOTOOLCHAIN=auto GOFLAGS=-trimpath \
        go install "github.com/editorconfig-checker/editorconfig-checker/v3/cmd/editorconfig-checker@v$EDITORCONFIG_CHECKER_VERSION"
}

install_lychee() {
    # Built outside the repository, so that its rust-toolchain.toml does not choose the compiler.
    (cd "$LINT_HOME" && cargo install --locked --root "$LINT_HOME/cargo" "lychee@$LYCHEE_VERSION")
    ln -sf "$LINT_HOME/cargo/bin/lychee" "$LINT_BIN/lychee"
}

if [ "$#" -eq 0 ]; then
    set -- python node go lychee
fi
for group in "$@"; do
    case "$group" in
    python) install_python ;;
    node) install_node ;;
    go) install_go ;;
    lychee) install_lychee ;;
    *)
        echo "install_lint_tools: unknown group '$group'" >&2
        exit 2
        ;;
    esac
done

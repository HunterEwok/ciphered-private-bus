#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

# Runs the linters of the repository. CI runs one check per job (.github/workflows/lint.yml and
# links.yml); the pre-commit hook runs "local", every check that needs no network. Each tool is
# found on PATH; .github/scripts/install_lint_tools.sh installs the versions CI uses.
#
# Usage: sh .github/scripts/lint.sh CHECK...
#   - shellcheck:   shell scripts and Git hooks (ShellCheck)
#   - ruff:         Python lint and format (Ruff, ruff.toml)
#   - wemake:       bare numbers and long names in Python (wemake-python-styleguide, .flake8)
#   - typos:        misspellings in all text and code (typos, _typos.toml)
#   - markdownlint: Markdown style (markdownlint-cli2, .markdownlint.yaml)
#   - actionlint:   GitHub Actions workflows (actionlint)
#   - editorconfig: the rules of .editorconfig (editorconfig-checker)
#   - links-offline: links to files and anchors in the public texts (lychee --offline, lychee.toml)
#   - links:        every link in the public texts, over the network (lychee, lychee.toml)
#   - local:        every check above except "links"
set -u

SCRIPTS=$(cd "$(dirname "$0")" && pwd) || exit 1
ROOT=$(git rev-parse --show-toplevel) || exit 1
cd "$ROOT" || exit 1

# The model files in models/ are kept unchanged while the models are being verified; the
# configuration files of the tools exclude them, and so do the file lists below. The lists pass over
# the files that a sparse checkout leaves out of the working tree.
public_texts() {
    python3 "$SCRIPTS/present_files.py" '*.md' '*.cff' '*.toml' '*.yml' '*.yaml' ':!:models/'
}

# Options that pass over the links to such files.
left_out_links() {
    python3 "$SCRIPTS/present_files.py" --left-out-links
}

shell_scripts() {
    python3 "$SCRIPTS/present_files.py" '*.sh' '.githooks/*' ':!:models/'
}

need() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "lint: $1 is not installed; run sh .github/scripts/install_lint_tools.sh" >&2
        return 1
    fi
}

# A tool that runs without its plugin or helper passes and checks nothing, so these are required
# too: flake8 needs the wemake-python-styleguide plugin, and actionlint checks the scripts of
# "run:" steps only with ShellCheck and Pyflakes, and skips them without a word when those are
# missing.
need_wemake() {
    need flake8 || return 1
    # flake8 wraps its version line, so the plugin name can be split across two lines.
    if ! flake8 --version 2>/dev/null | tr -d ' \n' | grep -q 'wemake-python-styleguide'; then
        echo "lint: flake8 runs without wemake-python-styleguide; run sh .github/scripts/install_lint_tools.sh" >&2
        return 1
    fi
}

run_check() {
    case "$1" in
    shellcheck) need shellcheck && shell_scripts | xargs -0 shellcheck ;;
    ruff) need ruff && ruff check . && ruff format --check . ;;
    wemake) need_wemake && flake8 ;;
    typos) need typos && typos ;;
    markdownlint) need markdownlint-cli2 && markdownlint-cli2 ;;
    actionlint) need actionlint && need shellcheck && need pyflakes &&
        actionlint -shellcheck "$(command -v shellcheck)" -pyflakes "$(command -v pyflakes)" ;;
    editorconfig) need editorconfig-checker && editorconfig-checker -no-color ;;
    links-offline) need lychee && { left_out_links; public_texts; } | xargs -0 lychee --no-progress --offline ;;
    links) need lychee && public_texts | xargs -0 lychee --no-progress ;;
    *)
        echo "lint: unknown check '$1'" >&2
        return 2
        ;;
    esac
}

if [ "$#" -eq 0 ]; then
    sed -n '/^# Usage:/,/^set -u/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//' >&2
    exit 2
fi

status=0
for check in "$@"; do
    if [ "$check" = local ]; then
        set -- shellcheck ruff wemake typos markdownlint actionlint editorconfig links-offline
        for each in "$@"; do
            run_check "$each" || status=1
        done
    else
        run_check "$check" || status=1
    fi
done
exit "$status"

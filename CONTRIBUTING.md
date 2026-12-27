# Contributing

Thank you for your interest in **Ciphered Private Bus** (**CPB**). For general help, see
[SUPPORT.md](SUPPORT.md). For branding and naming rules, see [BRAND.md](BRAND.md).

## Issues and discussions

- **Bugs:** open an issue using the **Bug report** form.
- **Ideas, protocol questions, and proposals:** open an issue using the **Feature request** form.
- **Security vulnerabilities:** do not open a public issue; follow [SECURITY.md](SECURITY.md).

## Outside code is not accepted

CPB is open source, not open contribution. Everyone may use, study, modify, and redistribute
it under [MPL-2.0](LICENSE), and build it into their own projects as source or as a package.
The repository itself is written by its maintainer alone:

- **Pull requests from outside are closed without review**, whatever their size or quality.
- **Patches attached to issues are not merged.** Describe the problem; the maintainer writes
  the change.

This keeps every line of the code and of the specification under one copyright holder, so
the provenance of the whole project is clear to everyone who depends on it.

What helps most is a precise report: what you did, what you expected, what happened, and
the version or commit you used.

## Maintainer workflow

The rest of this file records the conventions the maintainer follows.

## Local setup

- Install the Rust toolchain with [rustup](https://rustup.rs). The pinned channel and
  components in `rust-toolchain.toml` are installed automatically on first use.
- Enable the repository's Git hooks once per clone:

  ```sh
  git config core.hooksPath .githooks
  ```

  The hooks run the same hygiene check as CI (`.github/scripts/check_hygiene.py`) before
  each commit, on each commit message, and on the branch name and commits of each push.
- Install [Vale](https://vale.sh), which the hygiene check runs for terminology: `brew install
  vale` on macOS, or `sh .github/scripts/install_vale.sh` with Go installed (CI uses the
  version pinned in that script).
- Install the linters that the pre-commit hook and CI run (ShellCheck, Ruff, two rules of
  wemake-python-styleguide, typos, markdownlint-cli2, actionlint, editorconfig-checker and
  lychee) at the versions CI uses:

  ```sh
  sh .github/scripts/install_lint_tools.sh
  ```

  It needs Python 3, Node.js with npm, Go and Cargo, and links the tools into `~/.local/bin`.
  `sh .github/scripts/lint.sh local` runs every check that needs no network, as the hook does;
  `sh .github/scripts/lint.sh links` also checks the links over the network.

  `.github/lint/package.json` overrides the version of KaTeX, which markdownlint-cli2 brings in
  through micromark-extension-math (`katex: ^0.16.0`): KaTeX before 0.18.2 has a prototype
  pollution flaw ([GHSA-238p-pmpm-9mq7](https://osv.dev/vulnerability/GHSA-238p-pmpm-9mq7)).
  markdownlint only parses math and never renders it, so the flaw cannot be reached here; the
  override keeps the dependency audit clean. Remove it once micromark-extension-math accepts a
  KaTeX release with the fix.
- Before pushing, run:

  ```sh
  cargo fmt --all --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  cargo deny check            # requires `cargo install cargo-deny`
  python3 -m unittest discover -s .github/scripts -p 'test_*.py'
  python3 .github/scripts/check_format.py
  python3 .github/scripts/check_front_page.py
  python3 .github/scripts/check_api.py
  python3 .github/scripts/check_versions.py
  python3 .github/scripts/check_packages.py
  python3 .github/scripts/build_platforms.py table --check
  python3 .github/scripts/check_test_layout.py
  sh .github/scripts/compile_header.sh
  sh .github/scripts/lint.sh local
  ```

## Conventions

- **English only** in code, comments, documentation, commit messages, and issues.
- **License headers.** Every Rust source file starts with:

  ```rust
  // SPDX-License-Identifier: MPL-2.0
  // Copyright (C) 2026 HunterEwok
  ```

  Other source files and scripts start with the same two lines in their own comment style.
  Files that cannot carry headers (e.g., JSON test vectors, images) are covered by
  [REUSE.toml](REUSE.toml); `reuse lint` checks that every file has a valid license.
- **Repository hygiene.** CI rejects non-English text, non-ASCII characters outside common
  typographic punctuation, traces of AI tooling (generation notices, trailers, chat links,
  model names, tool configuration files, bot identities, or tool-named branches), local
  filesystem paths, and secrets in files, commit messages, and pull request text. Keep editor- and tool-specific
  files out of the repository; use `.git/info/exclude` for local ignores.
- <a id="terminology"></a>**Terminology.** Public text uses the established terms of the field,
  each with a source: USB 2.0, D-Bus, IETF RFCs, and the like. The repository holds
  documents about the bus itself, so it does not refer to records kept outside it. Vale
  checks this in files, file names, commit messages, branch names, and pull request text;
  the rules and how to add a term are in [`.github/vale/`](.github/vale/README.md). Run
  `vale <file>` to check one file.
- **Fuzz targets.** `tools/fuzz/` gives the crate `cpb` any bytes as messages, packet contents and stored
  records. CI runs them every night; `python3 tools/run_fuzzers.py SECONDS FOLDER` runs them here
  ([tools/fuzz/README.md](tools/fuzz/README.md)). The fuzzers of the conformance suite run every night too,
  with new inputs; `tools/run_suite_fuzzers.py` says how to run them here. `tools/run_random_tests.py` runs both
  until it is stopped, on all processors. `tools/run_guided_group.py` searches among the lives of a whole group and
  goes on from those that reach something new ([tools/fuzz-group/README.md](tools/fuzz-group/README.md)). An input at
  which a fuzzer failed becomes a test in the change that corrects the fault. `tools/play_life.py` plays one life of a
  whole group again and makes it shorter.
- **Checks of memory.** `tools/run_memory_checks.py` runs every test of the conformance suite with AddressSanitizer or
  Valgrind and says of each report whether it names the library or the tests. With Valgrind and a library built with
  optimization, give it `--suppressions crates/cpb-ffi/valgrind.supp`: that file names the places where such a build
  compares the unwritten content of an empty optional value before it tests whether the value is there.
- **What the tests do not see.** `tools/run_suite_mutants.py` changes the library on purpose, one small change at
  a time, and lists the changes that no test of the conformance suite notices. `tools/measure_corpus_coverage.py`
  counts the lines that the kept inputs of the fuzz targets reach.
- **Pull requests & branch protection.** Changes go into `main` through pull requests. A pull request has to pass
  the checks `ci-ok` and `hygiene`, and code scanning. `ci-ok` is the last job of `.github/workflows/ci.yml`, which
  calls the other workflows; it is green when every one of them passed. A new workflow for pull requests is called
  there and named in `needs` of `ci-ok`; `check_required_jobs.py` fails when one is forgotten. The parts in
  `.github/changes.toml` run only when their files change.
- **Commit messages.** Short summary line in the imperative mood (e.g., `"Add packet header
  parser"`), followed by a blank line and details if needed.
- **Changelog.** User-visible or protocol-visible changes go into
  [CHANGELOG.md](CHANGELOG.md) under *Unreleased*.
- **Speed.** An operation of the library may take only a little more instructions after a change than
  before it. When more is meant, add an entry of `[[speed.accepted_growth]]` with the reason to
  `.github/measurements.toml` in the same change. `python3 .github/scripts/measure_speed.py main`
  compares as CI does (requires Valgrind).
- **Rust code.** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and
  `cargo test` must pass. New protocol or cryptographic code must include unit tests and,
  where applicable, deterministic test vectors.
- **Coverage.** The tests of each crate keep the share of its lines that `.github/coverage-floors.toml`
  names; `sh .github/scripts/measure_coverage.sh FOLDER` measures it as CI does. To see which lines
  of a crate no test reaches, run `cargo llvm-cov --package CRATE --all-features --html` (requires
  `cargo install cargo-llvm-cov`).
- **Specification sync.** Any change to how the bus handles the group state, sessions,
  bootstrapping, packets and their keys, or the encoding of messages must update the
  specification in `docs/spec/` and, where they cover it, the models in `models/` in the same
  pull request.
- **Proof records.** `models/proofs.toml` records the last whole check of each model: the hash of its
  code, the tools and what they proved. When the code of a model changes, run its checks again and
  write the record from their output with
  `python3 .github/scripts/check_proof_records.py --record MODEL OUTPUT`. A change of a comment needs
  no new record.
- <a id="code-style"></a>**Code style.** Code is written for people to read, in every
  language of the repository and in the structures of the specification:
  - **No bare numbers.** A number that means something has a name: a constant, an enumeration
    value or a named number of the specification (for example `max_payload_length`, not
    `1024`). Plain counting values such as 0, 1 and 2, and the widths of the notation such as
    `2^16-1`, need no name.
  - **Meaningful names.** Functions, variables, types and files are named by what they are or
    do, in whole words of the field. A name is usually at most 64 characters; shorter is
    better while it stays clear.
  - **Checked in Python.** Two rules of wemake-python-styleguide check the Python scripts
    (`.flake8`): WPS432 for bare numbers and WPS118 for names longer than 64 characters. A test
    may write the values it expects as they are.

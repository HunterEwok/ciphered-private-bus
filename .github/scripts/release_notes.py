#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks the version of a release and writes its description.

  release_notes.py FILE --tag TAG   fails unless the tag, Cargo.toml and CHANGELOG.md name one version
  release_notes.py FILE             the same without a tag, for a rehearsal: if the changelog has no section of
                                    the version yet, the description has that of the unreleased changes

The description is the section of the changelog, the archives of the release, the versions inside it, and how to
check its files.
What the workflow needs of the version goes to the standard output: `version` and `candidate`.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import build_platforms
import check_versions

ROOT = Path(__file__).resolve().parents[2]
CHANGELOG = ROOT / "CHANGELOG.md"
FORMAT = ROOT / "docs" / "spec" / "format.md"
ARCHIVES = ROOT / ".github" / "release.toml"
PROJECT = "ciphered-private-bus"
REPOSITORY = "https://github.com/HunterEwok/ciphered-private-bus"
UNRELEASED = "Unreleased"
SECTION = re.compile(r"^## \[(?P<version>[^\]]+)\](?: - (?P<date>\d{4}-\d{2}-\d{2}))?$", re.MULTILINE)
FORMAT_VERSION = re.compile(r"`major_version = (\d+)`, `minor_version = (\d+)`")


class NotesError(Exception):
    """The version of the release or its description is wrong, and why."""


@dataclass(frozen=True)
class Versions:
    """The versions inside a release (docs/versioning.md)."""

    message_format: str
    bus: str
    protocols: str


def release_version() -> str:
    """The version of the release, from Cargo.toml."""
    return check_versions.release_version((ROOT / check_versions.MANIFEST).read_text(encoding="utf-8"))


def read_versions() -> Versions:
    """The versions of the message format and of both C interfaces."""
    found = FORMAT_VERSION.search(FORMAT.read_text(encoding="utf-8"))
    if found is None:
        raise NotesError(f"{FORMAT.name}: names no version of the message format")
    tables = [tomllib.loads((ROOT / path).read_text(encoding="utf-8")) for path in check_versions.INTERFACES]
    bus, protocols = (str(check_versions.interface_version(table)) for table in tables)
    return Versions(".".join(found.groups()), bus, protocols)


def changelog_section(text: str, version: str) -> str | None:
    """The changes of a version, None if the changelog has no section of it."""
    sections = list(SECTION.finditer(text))
    for section, following in zip(sections, [*sections[1:], None], strict=True):
        if section["version"] == version:
            if version != UNRELEASED and not section["date"]:
                raise NotesError(f"{CHANGELOG.name}: the section of {version} has no date")
            return text[section.end() : following.start() if following else len(text)].strip()
    return None


def check_tag(tag: str, version: str) -> None:
    """A tag is the letter v and the version of Cargo.toml."""
    if tag != f"{check_versions.TAG_PREFIX}{version}":
        raise NotesError(f"the tag {tag} does not name the version of {check_versions.MANIFEST}, {version}")


def released_changes(changelog: str, version: str, *, tagged: bool) -> str:
    """The changes to describe; without a tag they may still be the unreleased ones."""
    changes = changelog_section(changelog, version)
    if changes is None and not tagged:
        changes = changelog_section(changelog, UNRELEASED)
    if not changes:
        raise NotesError(f"{CHANGELOG.name}: no changes in the section of {version}")
    return changes


def as_a_cell(words: str) -> str:
    """Words as the text of a cell: a common first word gets its capital, a name such as iOS keeps its letters."""
    first = words.split(maxsplit=1)[0]
    return words.capitalize()[: len(first)] + words[len(first) :] if first.islower() else words


def archives_table(version: str) -> str:
    """The archives of a release, each with what it is for (.github/release.toml)."""
    text = build_platforms.PLATFORMS.read_text(encoding="utf-8")
    systems = {platform.triple: platform.system for platform in build_platforms.read_platforms(text)}
    rows = ["| Archive | For |", "| --- | --- |"]
    for name, table in tomllib.loads(ARCHIVES.read_text(encoding="utf-8"))["archive"].items():
        suffix = ".zip" if table.get("zip") else ".tar.gz"
        system = table.get("system") or systems[table["target"]]
        rows.append(f"| `{PROJECT}-{version}-{name}{suffix}` | {as_a_cell(system)} |")
    return "\n".join(rows)


def describe(version: str, changes: str, versions: Versions) -> str:
    """The description of a release."""
    tag = f"{check_versions.TAG_PREFIX}{version}"
    repository = REPOSITORY.removeprefix("https://github.com/")
    return f"""{changes}

## Archives

An archive holds the static libraries of both C interfaces and their headers. Its README names the files, and for a
microcontroller the memory a device needs. A program in Rust takes the packages from crates.io instead.

{archives_table(version)}

## Versions

| What | Version |
| --- | --- |
| Message format | {versions.message_format} |
| C interface of the bus, `include/cpb.h` | {versions.bus} |
| C interface of the application protocols, `include/cpb_application_protocols.h` | {versions.protocols} |

[Versions and Compatibility]({REPOSITORY}/blob/{tag}/docs/versioning.md) says what later releases keep.

## Check a file

With the [command line of GitHub](https://cli.github.com), in the folder of the files:

```sh
gh release verify {tag} --repo {repository}
gh attestation verify FILE --repo {repository} \\
  --signer-workflow {repository}/.github/workflows/release-attestation.yml \\
  --source-ref refs/tags/{tag} --deny-self-hosted-runners
sha256sum --check --ignore-missing SHA256SUMS
```

[Releases]({REPOSITORY}/blob/{tag}/docs/releases.md) says what each command proves and how to build the same
files from the source.
"""


def main(arguments: list[str]) -> int:
    """Runs the command line."""
    parser: Any = argparse.ArgumentParser(description="Checks the version of a release and describes it.")
    parser.add_argument("file", type=Path)
    parser.add_argument("--tag", default="", help="the tag of the release; empty for a rehearsal")
    options = parser.parse_args(arguments)
    version = release_version()
    parsed = check_versions.parse_version(version)
    if parsed is None:
        raise NotesError(f"{check_versions.MANIFEST}: {version} is no version of Semantic Versioning")
    if options.tag:
        check_tag(options.tag, version)
    changes = released_changes(CHANGELOG.read_text(encoding="utf-8"), version, tagged=bool(options.tag))
    options.file.write_text(describe(version, changes, read_versions()), encoding="utf-8")
    print(f"version={version}")
    print(f"candidate={'true' if parsed.suffix else 'false'}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except NotesError as error:
        print(f"release_notes: {error}", file=sys.stderr)
        sys.exit(1)

#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks the versions of the repository against the rules of docs/versioning.md.

  * The version of the release (Cargo.toml) is a version of Semantic Versioning.
  * Both C interfaces have a major version of 1 or more once the release has the version 1.0.0 or a
    later one without a pre-release suffix.
  * A C interface changes, against the last release, only as its version says: a removed or changed
    part needs a new major version of the interface and of the release, an added one a new minor
    version of the interface.

The last release is the tag v* of the highest version without a pre-release suffix. While there is
none, the interfaces are compared with the release candidate of the highest version, and the result is
printed and never fails, since a candidate may change anything; without any tag nothing is compared.

What an interface may add within a major version is written in docs/spec/api.md, Section 2.3: functions,
enumeration values, and fields at the end of a structure whose first field is struct_size.
Descriptions may change freely.

Usage: python3 .github/scripts/check_versions.py
"""

from __future__ import annotations

import re
import subprocess
import sys
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = "Cargo.toml"
INTERFACES = ("docs/spec/api.toml", "include/cpb_application_protocols.toml")
DEFAULT_VERSION_PREFIX = "CPB_API_VERSION"
# The names of the numbers of a version, after the prefix of its interface.
VERSION_PARTS = ("MAJOR", "MINOR", "PATCH")
TAG_PREFIX = "v"
# A structure may grow only if the caller gives its size here.
SIZE_FIELD = "struct_size"
FIRST_STABLE_MAJOR = 1

# https://semver.org/spec/v2.0.0.html, points 2, 9 and 10. The versions here have no build metadata.
NUMBER = r"(?:0|[1-9]\d*)"
IDENTIFIER = rf"(?:{NUMBER}|\d*[A-Za-z-][0-9A-Za-z-]*)"
VERSION = re.compile(rf"({NUMBER})\.({NUMBER})\.({NUMBER})(?:-({IDENTIFIER}(?:\.{IDENTIFIER})*))?")


@dataclass(frozen=True)
class Version:
    """A version of Semantic Versioning."""

    numbers: tuple[int, int, int]
    suffix: tuple[str, ...] = ()

    @property
    def major(self) -> int:
        """The first number."""
        return self.numbers[0]

    def precedence(self) -> tuple[Any, ...]:
        """The key that orders versions as point 11 of Semantic Versioning does."""
        parts = tuple((0, int(part), "") if part.isdigit() else (1, 0, part) for part in self.suffix)
        return (self.numbers, not self.suffix, parts)

    def __str__(self) -> str:
        text = ".".join(map(str, self.numbers))
        return f"{text}-{'.'.join(self.suffix)}" if self.suffix else text


def parse_version(text: str) -> Version | None:
    """The version written in `text`, None if it is no version."""
    match = VERSION.fullmatch(text)
    if match is None:
        return None
    major, minor, patch, suffix = match.groups()
    return Version((int(major), int(minor), int(patch)), tuple(suffix.split(".")) if suffix else ())


@dataclass
class Changes:
    """What differs between two descriptions of an interface."""

    breaking: list[str] = field(default_factory=list)
    added: list[str] = field(default_factory=list)


def by_name(entries: Iterable[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The entries of a table by their names."""
    return {entry["name"]: entry for entry in entries}


def version_prefix(interface: dict[str, Any]) -> str:
    """How the names of the version constants of an interface begin."""
    return interface["api"].get("version_prefix", DEFAULT_VERSION_PREFIX)


def interface_version(interface: dict[str, Any]) -> Version:
    """The version that the constants of an interface give."""
    constants = by_name(interface["constant"])
    major, minor, patch = (constants[f"{version_prefix(interface)}_{part}"]["value"] for part in VERSION_PARTS)
    return Version((major, minor, patch))


def compare_names(kind: str, old: dict[str, Any], new: dict[str, Any], changes: Changes) -> list[str]:
    """Notes what was removed and added, and returns the names that both descriptions have."""
    changes.breaking.extend(f"removed: {kind} {name}" for name in old if name not in new)
    changes.added.extend(f"{kind} {name}" for name in new if name not in old)
    return [name for name in old if name in new]


def layout(entry: dict[str, Any]) -> list[tuple[str, str, Any]]:
    """The fields of a structure or union as the compiler sees them."""
    return [(member["name"], member["type"], member.get("length")) for member in entry["fields"]]


def signature(entry: dict[str, Any]) -> tuple[str, list[str]]:
    """What a caller of a function has to know: the names of parameters are not part of it."""
    return entry["returns"], [parameter["type"] for parameter in entry["parameters"]]


def compare_enum(name: str, old: dict[str, Any], new: dict[str, Any], changes: Changes) -> None:
    """Values only join an enumeration; each keeps its number and its class."""
    old_values, new_values = by_name(old["values"]), by_name(new["values"])
    for value in compare_names(f"value of {name}:", old_values, new_values, changes):
        for key in ("value", "class"):
            before, after = old_values[value].get(key), new_values[value].get(key)
            if before != after:
                changes.breaking.append(f"changed: {key} of {value}, {before} to {after}")


def compare_struct(name: str, old: dict[str, Any], new: dict[str, Any], changes: Changes) -> None:
    """Fields join only the end of a structure whose first field is its size."""
    before, after = layout(old), layout(new)
    if after == before:
        return
    if before[0][0] == SIZE_FIELD and after[: len(before)] == before:
        changes.added.extend(f"field {name}.{member[0]}" for member in after[len(before) :])
        return
    changes.breaking.append(f"changed: fields of {name}")


def compare_function(name: str, old: dict[str, Any], new: dict[str, Any], changes: Changes) -> None:
    """A function keeps its signature, and stays safe to call from any thread."""
    if signature(old) != signature(new):
        changes.breaking.append(f"changed: signature of {name}")
    if old.get("thread_safe") and not new.get("thread_safe"):
        changes.breaking.append(f"changed: {name} is no longer thread-safe")


def compare_constant(name: str, old: dict[str, Any], new: dict[str, Any], changes: Changes) -> None:
    """A constant keeps its value."""
    if old["value"] != new["value"]:
        changes.breaking.append(f"changed: {name}, {old['value']} to {new['value']}")


def compare_union(name: str, old: dict[str, Any], new: dict[str, Any], changes: Changes) -> None:
    """A union keeps its members: a new one may change its size."""
    if layout(old) != layout(new):
        changes.breaking.append(f"changed: members of {name}")


def compare_nothing(_name: str, _old: dict[str, Any], _new: dict[str, Any], _changes: Changes) -> None:
    """An object whose layout the application does not see has nothing more to compare."""


COMPARISONS = {
    "constant": compare_constant,
    "enum": compare_enum,
    "struct": compare_struct,
    "union": compare_union,
    "opaque": compare_nothing,
    "callback": compare_function,
    "function": compare_function,
}
# The tables of a description that are no part of the interface a compiler sees.
OTHER_TABLES = frozenset({"api", "group"})


def compare_interfaces(old: dict[str, Any], new: dict[str, Any]) -> Changes:
    """What differs between two descriptions of an interface, its version aside."""
    unknown = (old.keys() | new.keys()) - COMPARISONS.keys() - OTHER_TABLES
    if unknown:
        raise ValueError(f"tables that are not compared: {', '.join(sorted(unknown))}")
    changes = Changes()
    version_names = {f"{version_prefix(new)}_{part}" for part in VERSION_PARTS}
    for kind, compare in COMPARISONS.items():
        before, after = by_name(old.get(kind, [])), by_name(new.get(kind, []))
        for name in compare_names(kind, before, after, changes):
            if name not in version_names:
                compare(name, before[name], after[name], changes)
    return changes


def judge_changes(changes: Changes, old: Version, new: Version) -> list[str]:
    """What is wrong with the new version of an interface that changed so."""
    if new.numbers < old.numbers:
        return [f"its version goes back from {old} to {new}"]
    if new.major > old.major:
        return []
    if changes.breaking:
        return [f"needs a new major version after {old}: {change}" for change in changes.breaking]
    if changes.added and new.numbers[:2] == old.numbers[:2]:
        return [f"needs a new minor version after {old}: added {change}" for change in changes.added]
    return []


def check_stable(release: Version, interfaces: dict[str, Version]) -> list[str]:
    """A release without a suffix from 1.0.0 on promises a C interface, so its version is 1.0.0 or later."""
    if release.suffix or release.major < FIRST_STABLE_MAJOR:
        return []
    return [
        f"{path}: the interface has the version {version}, and the release {release} needs 1.0.0 or later"
        for path, version in interfaces.items()
        if version.major < FIRST_STABLE_MAJOR
    ]


def last_release(tags: Iterable[str]) -> tuple[str, Version] | None:
    """The tag to compare with: the highest release, or while there is none, the highest candidate."""
    versions = {tag: parse_version(tag.removeprefix(TAG_PREFIX)) for tag in tags if tag.startswith(TAG_PREFIX)}
    known = [(tag, version) for tag, version in versions.items() if version is not None]
    released = [pair for pair in known if not pair[1].suffix]
    return max(released or known, key=lambda pair: pair[1].precedence(), default=None)


def git(*arguments: str) -> str:
    """The output of git in the repository."""
    return subprocess.run(["git", *arguments], cwd=ROOT, check=True, capture_output=True, text=True).stdout


def release_version(manifest: str) -> str:
    """The version of the workspace in the text of its manifest."""
    return tomllib.loads(manifest)["workspace"]["package"]["version"]


def check_against(tag: str, release: Version, interfaces: dict[str, dict[str, Any]]) -> list[str]:
    """Compares every interface, and the version of the release, with those of `tag`."""
    before = parse_version(release_version(git("show", f"{tag}:{MANIFEST}")))
    errors = []
    for path, new in interfaces.items():
        old = tomllib.loads(git("show", f"{tag}:{path}"))
        old_version, new_version = interface_version(old), interface_version(new)
        changes = compare_interfaces(old, new)
        print(f"{path}: {old_version} in {tag}, {new_version} now")
        for change in (*changes.breaking, *(f"added: {item}" for item in changes.added)):
            print(f"  {change}")
        errors.extend(f"{path}: {error}" for error in judge_changes(changes, old_version, new_version))
        if before and new_version.major > old_version.major and release.major == before.major:
            errors.append(f"{path}: a new major version of the interface needs a new major version of the release")
    return errors


def main() -> int:
    """Checks the repository and prints what is wrong."""
    text = release_version((ROOT / MANIFEST).read_text(encoding="utf-8"))
    release = parse_version(text)
    if release is None:
        print(f"{MANIFEST}: {text} is no version of Semantic Versioning", file=sys.stderr)
        return 1
    interfaces = {path: tomllib.loads((ROOT / path).read_text(encoding="utf-8")) for path in INTERFACES}
    versions = {path: interface_version(interface) for path, interface in interfaces.items()}
    print(f"release {release}; " + "; ".join(f"{path} {version}" for path, version in versions.items()))
    errors = check_stable(release, versions)
    found = last_release(git("tag", "--list", f"{TAG_PREFIX}*").split())
    if found is None:
        print("There is no release yet: nothing to compare with.")
    else:
        tag, tagged = found
        differences = check_against(tag, release, interfaces)
        if tagged.suffix:
            for difference in differences:
                print(f"note, {tag} is a candidate: {difference}")
        else:
            errors.extend(differences)
    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

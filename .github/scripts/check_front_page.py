# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks the front page of the repository: README.md, its quoted text and the About settings.

- Every repository path that README.md names, in a link or in its tables, exists; so does every
  path that a tracked public text names in a relative link or in a code span. In a sparse checkout
  the texts left out of the working tree are not read, and a path to one of the files left out
  counts as one that exists. The published sources of others are not read: the paths in them are
  those of their own repository.
- A block of README.md marked `<!-- from FILE: SECTION -->` ... `<!-- end -->` is the text of
  that section of FILE, word for word, without the source notes in italics.
- .github/about.toml holds a description of at most MAX_DESCRIPTION_LENGTH characters and at
  most MAX_TOPICS topics in the form GitHub accepts.
- With --remote, the description and topics that GitHub shows for the repository are those of
  .github/about.toml (read with the REST API, GET /repos/{owner}/{repo}).

Run: python3 .github/scripts/check_front_page.py [--remote]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tomllib
import urllib.request
from collections.abc import Iterable
from pathlib import Path

from present_files import tracked_files

REPO_ROOT = Path(__file__).resolve().parents[2]
README = REPO_ROOT / "README.md"
ABOUT = REPO_ROOT / ".github" / "about.toml"
REPOSITORY = "HunterEwok/ciphered-private-bus"
API = "https://api.github.com"
API_TIMEOUT_SECONDS = 30

# GitHub's limits for the About settings: a description of 350 characters; topics of lowercase
# letters, digits and hyphens, at most 50 characters each, at most 20 of them.
MAX_DESCRIPTION_LENGTH = 350
MAX_TOPICS = 20
TOPIC_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,49}")

LINK_RE = re.compile(r"\]\(([^)#\s]+)(?:#[^)]*)?\)")
TABLE_PATH_RE = re.compile(r"^\|\s*`([^`]+)`\s*\|", re.MULTILINE)
CODE_PATH_RE = re.compile(r"`([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]*)`")
PUBLIC_TEXT = (".md", ".yml", ".yaml", ".toml", ".cff", ".rs")
# Paths in code spans that are not paths of this repository.
OUTSIDE = {
    "HunterEwok/ciphered-private-bus",  # the repository's own name on GitHub
    ".git/info/exclude",  # inside each clone's Git directory, never tracked
    "include/mbedtls/mbedtls_config.h",  # a file of Mbed TLS, cited in the message format
    # Files of the open-source implementation of Matter, cited in the message format.
    "src/app/server/CommissioningWindowManager.cpp",
    "src/setup_payload/SetupPayload.cpp",
    "src/crypto/CHIPCryptoPAL.h",
}
# Published sources of others, kept byte for byte.
UNCHANGED_SOURCE_PREFIXES = ("crates/cpb-mldsa-native/mldsa-native/",)
QUOTE_RE = re.compile(r"<!-- from (\S+): (.+?) -->\n(.*?)\n<!-- end -->", re.DOTALL)


def is_external(target: str) -> bool:
    return re.match(r"[a-z][a-z0-9+.-]*:", target) is not None


def left_out_paths(names: Iterable[str]) -> frozenset[str]:
    """The files left out of a sparse checkout and the folders that hold them."""
    paths: set[str] = set()
    for name in names:
        paths.add(name)
        paths.update(folder.as_posix() for folder in Path(name).parents)
    return frozenset(paths)


def path_exists(target: str, folder: str, root: Path, left_out: frozenset[str]) -> bool:
    """Whether a path read from `folder` names a file of the working tree or one left out of it."""
    return (root / folder / target).exists() or os.path.normpath(Path(folder) / target) in left_out


def check_paths(readme: str, root: Path, errors: list[str], left_out: frozenset[str] = frozenset()) -> None:
    targets = [t for t in LINK_RE.findall(readme) if not is_external(t)]
    targets += TABLE_PATH_RE.findall(readme)
    for target in targets:
        if not path_exists(target, "", root, left_out):
            errors.append(f"README.md names {target}, which does not exist")


def check_public_paths(root: Path, files: list[str], errors: list[str], left_out: frozenset[str] = frozenset()) -> None:
    """A public text names only paths that exist: relative links of Markdown files and paths in
    code spans, read from the file's own folder or from the root."""
    for name in files:
        if not name.endswith(PUBLIC_TEXT) or name.startswith(UNCHANGED_SOURCE_PREFIXES):
            continue
        text = (root / name).read_text(encoding="utf-8")
        folder = Path(name).parent.as_posix()
        named = [p for p in CODE_PATH_RE.findall(text) if p not in OUTSIDE]
        if name.endswith(".md"):
            named += [t for t in LINK_RE.findall(text) if not is_external(t)]
        for target in named:
            if not (path_exists(target, folder, root, left_out) or path_exists(target, "", root, left_out)):
                errors.append(f"{name} names {target}, which does not exist")


def section_text(markdown: str, heading: str) -> str | None:
    """The body of the section `## heading`, without source notes (paragraphs in italics)."""
    m = re.search(rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)", markdown, re.DOTALL | re.MULTILINE)
    if not m:
        return None
    paragraphs = [p.strip() for p in m.group(1).strip().split("\n\n")]
    return "\n\n".join(p for p in paragraphs if not (p.startswith("*") and p.endswith("*")))


def check_quotes(readme: str, root: Path, errors: list[str]) -> None:
    for source, heading, quoted in QUOTE_RE.findall(readme):
        path = root / source
        if not path.is_file():
            errors.append(f"README.md quotes {source}, which does not exist")
            continue
        text = section_text(path.read_text(encoding="utf-8"), heading)
        if text is None:
            errors.append(f"README.md quotes the section '{heading}' of {source}, which it does not have")
        elif text != quoted.strip():
            errors.append(f"README.md: the quoted section '{heading}' differs from {source}; copy it again")


def check_about(about: dict, errors: list[str]) -> None:
    description = about.get("description", "")
    topics = about.get("topics", [])
    if not description:
        errors.append(".github/about.toml has no description")
    if len(description) > MAX_DESCRIPTION_LENGTH:
        errors.append(
            f".github/about.toml: the description is {len(description)} characters, above {MAX_DESCRIPTION_LENGTH}"
        )
    if len(topics) > MAX_TOPICS:
        errors.append(f".github/about.toml: {len(topics)} topics, above {MAX_TOPICS}")
    for topic in topics:
        if not TOPIC_RE.fullmatch(topic):
            errors.append(f".github/about.toml: the topic '{topic}' is not lowercase letters, digits and hyphens")
    if len(set(topics)) != len(topics):
        errors.append(".github/about.toml: a topic is listed twice")


def fetch_repository(repository: str, token: str | None) -> dict:
    request = urllib.request.Request(f"{API}/repos/{repository}")  # noqa: S310 (fixed https URL)
    request.add_header("Accept", "application/vnd.github+json")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=API_TIMEOUT_SECONDS) as response:  # noqa: S310 (fixed https URL)
        return json.load(response)


def check_remote(about: dict, shown: dict, errors: list[str]) -> None:
    if (shown.get("description") or "") != about.get("description", ""):
        errors.append("GitHub shows another description than .github/about.toml; set it in Settings, About")
    if sorted(shown.get("topics") or []) != sorted(about.get("topics", [])):
        errors.append("GitHub shows other topics than .github/about.toml; set them in Settings, About")


def check(root: Path = REPO_ROOT, remote: dict | None = None, files: list[str] | None = None) -> list[str]:
    errors: list[str] = []
    present, skipped = tracked_files(root) if files is None else (files, [])
    left_out = left_out_paths(skipped)
    check_public_paths(root, present, errors, left_out)
    readme = (root / "README.md").read_text(encoding="utf-8")
    check_paths(readme, root, errors, left_out)
    check_quotes(readme, root, errors)
    about = tomllib.loads((root / ".github" / "about.toml").read_text(encoding="utf-8"))
    check_about(about, errors)
    if remote is not None:
        check_remote(about, remote, errors)
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--remote", action="store_true", help="also compare with the About settings on GitHub")
    args = parser.parse_args(argv)
    remote = fetch_repository(REPOSITORY, os.environ.get("GITHUB_TOKEN")) if args.remote else None
    errors = check(REPO_ROOT, remote)
    if errors:
        print("Front page check failed:")
        for e in errors:
            print(f"  - {e}")
        return 1
    print("Front page check passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

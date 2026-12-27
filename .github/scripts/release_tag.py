#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Checks that the tag of a release is signed.

A release is built only from an annotated tag with a signature that GitHub has verified: the signature is
made with a key of the account that set the tag, and the account has published that key as one that signs
(docs/releases.md). The script asks GitHub for the tag and fails unless it is such a tag.

Usage: python3 .github/scripts/release_tag.py TAG

Environment:
  GITHUB_REPOSITORY  the repository, as OWNER/NAME
  GH_TOKEN           a token that may read the contents of the repository
"""

from __future__ import annotations

import json
import os
import sys
import urllib.request
from collections.abc import Callable
from typing import Any

API = "https://api.github.com"
TIMEOUT_SECONDS = 30
# The kind of Git object that an annotated tag is; a tag without a message of its own names a commit.
TAG_OBJECT = "tag"
COMMIT_OBJECT = "commit"

Read = Callable[[str], dict[str, Any]]


class TagError(Exception):
    """The tag is not one a release is built from, and why."""


def read_from_github(repository: str, token: str) -> Read:
    """A reader of the paths of one repository in the interface of GitHub."""

    def read(path: str) -> dict[str, Any]:
        # The address is that of GitHub and always https.
        request = urllib.request.Request(  # noqa: S310
            f"{API}/repos/{repository}/{path}",
            headers={"Accept": "application/vnd.github+json", "Authorization": f"Bearer {token}"},
        )
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as reply:  # noqa: S310
            document: dict[str, Any] = json.loads(reply.read().decode())
            return document

    return read


def check_tag(tag: str, read: Read) -> str:
    """The commit that the signed tag names; raises TagError for a tag that is not signed and verified."""
    named = read(f"git/ref/tags/{tag}")["object"]
    if named["type"] != TAG_OBJECT:
        raise TagError(f"the tag {tag} has no signature: it is not an annotated tag; set it with `git tag -s`")
    annotated = read(f"git/tags/{named['sha']}")
    verification = annotated.get("verification") or {}
    if verification.get("verified") is not True:
        reason = verification.get("reason", "unknown")
        raise TagError(f"GitHub has not verified the signature of the tag {tag}: {reason}")
    target = annotated["object"]
    if target["type"] != COMMIT_OBJECT:
        raise TagError(f"the tag {tag} names a {target['type']}, not a commit")
    commit: str = target["sha"]
    return commit


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    token = os.environ.get("GH_TOKEN", "")
    if not repository or not token:
        print("GITHUB_REPOSITORY and GH_TOKEN have to be set", file=sys.stderr)
        return 2
    try:
        commit = check_tag(argv[0], read_from_github(repository, token))
    except TagError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"The tag {argv[0]} is signed, and GitHub has verified its signature; it names the commit {commit}.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for release_tag.py: a release is built only from a signed tag that GitHub has verified.

Run: python3 -m unittest discover -s .github/scripts -p 'test_release_*.py'
"""

import sys
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import release_tag as t

TAG = "v1.0.0-rc.1"
# A name of a Git object: 40 hexadecimal digits.
OBJECT_NAME_LENGTH = 40
TAG_SHA = "a" * OBJECT_NAME_LENGTH
COMMIT_SHA = "b" * OBJECT_NAME_LENGTH


def reader(kind: str, verification: dict[str, Any] | None, target: str = "commit") -> t.Read:
    """What GitHub answers for a tag that names an object of `kind`, with `verification` of the annotated tag."""
    documents: dict[str, dict[str, Any]] = {
        f"git/ref/tags/{TAG}": {"ref": f"refs/tags/{TAG}", "object": {"type": kind, "sha": TAG_SHA}},
        f"git/tags/{TAG_SHA}": {
            "tag": TAG,
            "object": {"type": target, "sha": COMMIT_SHA},
            **({} if verification is None else {"verification": verification}),
        },
    }
    return lambda path: documents[path]


class ReleaseTagTest(unittest.TestCase):
    def test_a_verified_signature_is_taken(self) -> None:
        read = reader("tag", {"verified": True, "reason": "valid"})
        self.assertEqual(t.check_tag(TAG, read), COMMIT_SHA)

    def test_a_tag_without_an_object_of_its_own_is_refused(self) -> None:
        with self.assertRaisesRegex(t.TagError, "not an annotated tag"):
            t.check_tag(TAG, reader("commit", None))

    def test_an_annotated_tag_without_a_signature_is_refused(self) -> None:
        with self.assertRaisesRegex(t.TagError, "unsigned"):
            t.check_tag(TAG, reader("tag", {"verified": False, "reason": "unsigned"}))

    def test_a_signature_with_a_key_github_does_not_know_is_refused(self) -> None:
        with self.assertRaisesRegex(t.TagError, "unknown_key"):
            t.check_tag(TAG, reader("tag", {"verified": False, "reason": "unknown_key"}))

    def test_an_answer_without_a_verification_is_refused(self) -> None:
        with self.assertRaisesRegex(t.TagError, "unknown"):
            t.check_tag(TAG, reader("tag", None))

    def test_a_tag_of_something_else_than_a_commit_is_refused(self) -> None:
        with self.assertRaisesRegex(t.TagError, "not a commit"):
            t.check_tag(TAG, reader("tag", {"verified": True, "reason": "valid"}, target="tree"))


if __name__ == "__main__":
    unittest.main()

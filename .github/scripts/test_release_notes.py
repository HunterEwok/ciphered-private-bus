# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for release_notes.py and find_unpublished.py: the version of a release, its changes and what
crates.io still needs.

Run: python3 -m unittest discover -s .github/scripts -p 'test_release_*.py'
"""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import find_unpublished as u
import release_notes as n

CHANGELOG = """# Changelog

## [Unreleased]

### Added

- Next.

## [1.0.0-rc.2] - 2027-01-02

- Second.

## [1.0.0-rc.1]

- First.
"""


class Notes(unittest.TestCase):
    def test_section_of_a_version(self):
        """A section ends where the next one begins."""
        self.assertEqual(n.changelog_section(CHANGELOG, "1.0.0-rc.2"), "- Second.")
        self.assertEqual(n.changelog_section(CHANGELOG, n.UNRELEASED), "### Added\n\n- Next.")

    def test_section_needs_its_date(self):
        """A version is released on a day."""
        with self.assertRaisesRegex(n.NotesError, "no date"):
            n.changelog_section(CHANGELOG, "1.0.0-rc.1")

    def test_a_tag_needs_the_section(self):
        """Without a tag the unreleased changes stand in for the section."""
        self.assertIn("Next", n.released_changes(CHANGELOG, "1.0.0", tagged=False))
        with self.assertRaisesRegex(n.NotesError, "no changes in the section of 1.0.0"):
            n.released_changes(CHANGELOG, "1.0.0", tagged=True)

    def test_tag(self):
        """The tag is that of Cargo.toml."""
        n.check_tag("v1.0.0-rc.1", "1.0.0-rc.1")
        for tag in ("v1.0.0", "1.0.0-rc.1", "v1.0.0-rc.1+1"):
            with self.assertRaises(n.NotesError):
                n.check_tag(tag, "1.0.0-rc.1")

    def test_the_repository_names_its_versions(self):
        """The changelog and the format of this repository are read."""
        # The changes of the version in Cargo.toml: under its own heading once a release names it, unreleased before.
        changelog = n.CHANGELOG.read_text(encoding="utf-8")
        self.assertTrue(n.released_changes(changelog, n.release_version(), tagged=False))
        description = n.describe("1.0.0", "- Change.", n.read_versions())
        self.assertIn("| Message format | 1.0 |", description)
        self.assertIn("gh release verify v1.0.0 ", description)
        self.assertIn("| `ciphered-private-bus-1.0.0-linux-x86_64.tar.gz` | Linux with glibc, x86-64 |", description)
        self.assertIn("| `ciphered-private-bus-1.0.0-ios.zip` | iOS and iPadOS, with their simulators |", description)
        self.assertIn("-cortex-m4f.tar.gz` | Microcontrollers with Arm Cortex-M4F or Cortex-M7F |", description)


class Unpublished(unittest.TestCase):
    def setUp(self):
        self.index = {"one": json.dumps({"vers": "1.0.0"}), "two": json.dumps({"vers": "1.0.0-rc.1"})}

    def packages(self, version):
        """What to send of a version."""
        return u.packages_to_send(version, ["one", "two"], self.index.get)[0]

    def test_only_what_is_missing_is_sent(self):
        """A publication that stopped halfway goes on where it stopped."""
        self.assertEqual(self.packages("1.0.0"), ["two"])
        self.assertEqual(self.packages("1.0.1"), ["one", "two"])

    def test_everything_is_there(self):
        """A version is sent once."""
        self.index["two"] += "\n" + json.dumps({"vers": "1.0.0", "yanked": True}) + "\n"
        self.assertEqual(self.packages("1.0.0"), [])

    def test_a_new_package_waits_for_the_first_publication(self):
        """crates.io takes no first version without a stored key, so nothing is sent."""
        del self.index["two"]
        self.assertEqual(self.packages("1.0.1"), [])

    def test_path_in_the_index(self):
        """https://doc.rust-lang.org/cargo/reference/registry-index.html"""
        self.assertEqual(u.index_path("ciphered-private-bus"), "ci/ph/ciphered-private-bus")


if __name__ == "__main__":
    unittest.main()

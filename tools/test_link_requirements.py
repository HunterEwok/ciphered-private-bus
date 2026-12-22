# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
"""Tests of tools/link_requirements.py."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import link_requirements

TEST_FILE = """//! Tests of something.

/// One test.
///
/// Requirement: F-001
/// Requirement: T-002
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn first_test() -> Result<(), Failure> {
    Ok(())
}

/// Not a test.
///
/// Requirement: T-003
fn helper() {}

#[test]
fn second_test() {}
"""

TABLE = """[[keyword]]
id = "F-001"
tests = []

[[transition]]
id = "T-002"
tests = ["tests/other.rs::kept"]

[[transition]]
id = "T-003"
tests = []
"""


class LinkTest(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        root = Path(self.folder.name)
        self.path = root / "tests" / "conformance" / "tests" / "sample.rs"
        self.path.parent.mkdir(parents=True)
        self.path.write_text(TEST_FILE, encoding="utf-8")
        self.original_root = link_requirements.ROOT
        link_requirements.ROOT = root
        self.addCleanup(setattr, link_requirements, "ROOT", self.original_root)
        self.original_folder = link_requirements.TEST_FOLDER
        link_requirements.TEST_FOLDER = self.path.parent
        self.addCleanup(setattr, link_requirements, "TEST_FOLDER", self.original_folder)

    def test_a_citation_names_the_test_it_stands_above(self) -> None:
        cited = link_requirements.citations_of_file(self.path)
        prefix = "tests/conformance/tests/sample.rs::"
        self.assertEqual(cited["F-001"], {prefix + "first_test"})
        self.assertEqual(cited["T-002"], {prefix + "first_test"})
        self.assertNotIn("T-003", cited)

    def test_a_citation_of_a_whole_file_is_an_error(self) -> None:
        self.assertEqual(link_requirements.file_citations(), [])
        self.path.write_text("//! Requirement: F-001\n" + TEST_FILE, encoding="utf-8")
        self.assertEqual(link_requirements.file_citations(), ["tests/conformance/tests/sample.rs:1: F-001"])
        self.assertNotIn(
            "tests/conformance/tests/sample.rs::second_test",
            link_requirements.citations_of_file(self.path)["F-001"],
        )
        self.assertEqual(link_requirements.main(["--check"]), 1)

    def test_linking_adds_and_keeps(self) -> None:
        cited = link_requirements.citations_of_file(self.path)
        result, changed = link_requirements.linked(TABLE, cited)
        self.assertEqual(changed, ["F-001", "T-002"])
        self.assertIn('tests = ["tests/conformance/tests/sample.rs::first_test", "tests/other.rs::kept"]', result)
        again, changed_again = link_requirements.linked(result, cited)
        self.assertEqual((again, changed_again), (result, []))


if __name__ == "__main__":
    unittest.main()

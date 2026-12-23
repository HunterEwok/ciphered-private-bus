# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok
"""Tests of tools/link_requirements.py."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import link_requirements

TEST_FILE = """//! Tests of something.

/// One test.
///
/// Requirement: F-001
/// Requirement: T-001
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
id = "T-001"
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
        self.table = root / "tests" / "requirements.toml"
        self.table.write_text(TABLE, encoding="utf-8")
        self.other_table = root / "tests" / "application-protocols.toml"
        self.other_table.write_text(TABLE, encoding="utf-8")
        self.other_folder = root / "tests" / "application-protocols" / "tests"
        self.other_folder.mkdir(parents=True)
        self.original_tables = link_requirements.TABLES
        link_requirements.TABLES = {self.table: self.path.parent, self.other_table: self.other_folder}
        self.addCleanup(setattr, link_requirements, "TABLES", self.original_tables)

    def test_a_citation_names_the_test_it_stands_above(self) -> None:
        cited = link_requirements.citations_of_file(self.path)
        prefix = "tests/conformance/tests/sample.rs::"
        self.assertEqual(cited["F-001"], {prefix + "first_test"})
        self.assertEqual(cited["T-001"], {prefix + "first_test"})
        self.assertNotIn("T-003", cited)

    def test_a_citation_of_a_whole_file_is_an_error(self) -> None:
        self.assertEqual(link_requirements.file_citations(self.path.parent), [])
        self.path.write_text("//! Requirement: F-001\n" + TEST_FILE, encoding="utf-8")
        misplaced = link_requirements.file_citations(self.path.parent)
        self.assertEqual(misplaced, ["tests/conformance/tests/sample.rs:1: F-001"])
        self.assertNotIn(
            "tests/conformance/tests/sample.rs::second_test",
            link_requirements.citations_of_file(self.path)["F-001"],
        )
        self.assertEqual(link_requirements.main(["--check"]), 1)

    def test_linking_adds_and_keeps(self) -> None:
        cited = link_requirements.citations_of_file(self.path)
        result, changed = link_requirements.linked(TABLE, cited)
        self.assertEqual(changed, ["F-001", "T-001"])
        self.assertIn('tests = ["tests/conformance/tests/sample.rs::first_test", "tests/other.rs::kept"]', result)
        again, changed_again = link_requirements.linked(result, cited)
        self.assertEqual((again, changed_again), (result, []))

    def test_each_table_is_linked_with_its_own_tests(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(link_requirements.main(["--check"]), 1)
            self.assertEqual(link_requirements.main([]), 0)
            self.assertEqual(link_requirements.main(["--check"]), 0)
        self.assertIn("sample.rs::first_test", self.table.read_text(encoding="utf-8"))
        self.assertEqual(self.other_table.read_text(encoding="utf-8"), TABLE)
        (self.other_folder / "bytes.rs").write_text(TEST_FILE, encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(link_requirements.main(["--check"]), 1)
            self.assertEqual(link_requirements.main([]), 0)
        self.assertIn("application-protocols/tests/bytes.rs::first_test", self.other_table.read_text(encoding="utf-8"))
        self.assertNotIn("bytes.rs", self.table.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

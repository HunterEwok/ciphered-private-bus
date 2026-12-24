# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of check_packages.py."""

from __future__ import annotations

import unittest

import check_packages

NAME = "ciphered-private-bus"


class PackagesTest(unittest.TestCase):
    """The names and the files of the packages."""

    def test_publishable_by_manifest(self) -> None:
        """Cargo gives null for a crate that may be published and an empty list for one that may not."""
        packages = [{"name": "open", "publish": None}, {"name": "closed", "publish": []}]
        self.assertEqual(check_packages.publishable({"packages": packages}), ["open"])

    def test_the_list_is_complete(self) -> None:
        """The packages of the list pass."""
        self.assertEqual(check_packages.compare_names(check_packages.PUBLISHED), [])

    def test_unlisted_package(self) -> None:
        """A crate does not become a package by its manifest alone."""
        errors = check_packages.compare_names([*check_packages.PUBLISHED, "cpb-ffi"])
        self.assertEqual(errors, ["cpb-ffi: its manifest allows a publication, and the list here does not"])

    def test_package_closed_by_its_manifest(self) -> None:
        """A package of the list that can no longer be published is named."""
        errors = check_packages.compare_names(check_packages.PUBLISHED - {NAME})
        self.assertEqual(errors, [f"{NAME}: its manifest allows no publication"])

    def test_files(self) -> None:
        """A package needs its README and its license."""
        self.assertEqual(check_packages.check_files(NAME, ["LICENSE", "README.md", "src/lib.rs"]), [])
        self.assertEqual(check_packages.check_files(NAME, ["README.md", "src/LICENSE"]), [f"{NAME}: has no LICENSE"])

    def test_test_data(self) -> None:
        """A package holds no test data."""
        files = ["LICENSE", "README.md", "testdata/vectors.json"]
        self.assertEqual(check_packages.check_files(NAME, files), [f"{NAME}: holds test data, testdata/vectors.json"])


if __name__ == "__main__":
    unittest.main()

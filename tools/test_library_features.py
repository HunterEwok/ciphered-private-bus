# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of the choice of build features (tools/library_features.py)."""

import unittest

import library_features

FEATURES = {
    "default": ["complete"],
    "complete": ["host", "key"],
    "host": [],
    "key": [],
    "suite": ["key"],
}


class FeaturesTest(unittest.TestCase):
    def test_a_part_goes_with_every_feature_that_brings_it_in(self) -> None:
        self.assertEqual(library_features.features_without(FEATURES, "host"), ["key", "suite"])

    def test_only_what_brings_the_part_in_goes(self) -> None:
        self.assertEqual(library_features.features_without(FEATURES, "suite"), ["complete", "default", "host", "key"])


if __name__ == "__main__":
    unittest.main()

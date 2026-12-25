# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for check_rust_interface.py: with which release it compares, and when a difference fails.

Run: python3 -m unittest discover -s .github/scripts -p 'test_check_rust_interface.py'
"""

import contextlib
import io
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_rust_interface as c

DIFFERS = 1


class Comparison(unittest.TestCase):
    def compare(self, tags, version):
        """The exit code with these tags and this version, if the interface differs, and the command that ran."""
        done = subprocess.CompletedProcess([], DIFFERS)
        with (
            mock.patch.object(c.check_versions, "git", return_value=tags),
            mock.patch.object(c.release_notes, "release_version", return_value=version),
            mock.patch.object(c.subprocess, "run", return_value=done) as run,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            return c.main([]), run.call_args and run.call_args.args[0]

    def test_no_release_yet(self):
        """Nothing is compared before the first tag."""
        self.assertEqual(self.compare("", "0.0.0"), (0, None))

    def test_after_a_release_a_difference_fails(self):
        """The last release counts, not a later candidate."""
        status, command = self.compare("v1.0.0\nv1.1.0-rc.1", "1.1.0")
        self.assertEqual(status, DIFFERS)
        self.assertEqual(command, c.command("v1.0.0"))

    def test_after_a_candidate_a_difference_is_only_shown(self):
        """A candidate may change anything."""
        status, command = self.compare("v1.0.0-rc.1", "1.0.0-rc.2")
        self.assertEqual(status, 0)
        self.assertEqual(command, c.command("v1.0.0-rc.1"))

    def test_a_new_major_version_may_change(self):
        """Nothing is promised between major versions."""
        self.assertEqual(self.compare("v1.4.0", "2.0.0-rc.1"), (0, None))

    def test_every_package_is_compared(self):
        """The command names each package for crates.io."""
        self.assertEqual(c.command("v1.0.0").count("--package"), len(c.check_packages.PUBLISHED))


if __name__ == "__main__":
    unittest.main()

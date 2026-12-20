# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of check_change_scope.py, on lists of paths and on a scratch Git repository."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import check_change_scope as s


class ScopeTest(unittest.TestCase):
    def test_one_side_is_allowed(self) -> None:
        self.assertIsNone(s.scope_error("c", ["crates/cpb/src/lib.rs", "Cargo.lock", "docs/spec/api.md"]))
        self.assertIsNone(s.scope_error("c", ["tests/requirements.toml", "tools/make.py", "vectors/a.json"]))
        self.assertIsNone(s.scope_error("c", []))

    def test_both_sides_are_an_error(self) -> None:
        error = s.scope_error("commit abc", ["crates/cpb/src/lib.rs", "vectors/a.json"])
        self.assertIsNotNone(error)
        self.assertIn("crates/cpb/src/lib.rs", str(error))
        self.assertIn("vectors/a.json", str(error))

    def test_prefix_is_a_folder(self) -> None:
        self.assertIsNone(s.scope_error("c", ["crates/cpb/x.rs", "testsuite.md", ".github/scripts/tests.py"]))


class RangeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.previous = Path.cwd()
        os.chdir(self.folder.name)
        self.addCleanup(os.chdir, self.previous)
        self.git("init", "--quiet")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        self.base = self.commit({"README.md": "base"})

    def git(self, *arguments: str) -> str:
        done = subprocess.run(["git", *arguments], check=True, capture_output=True, text=True)
        return done.stdout.strip()

    def commit(self, files: dict[str, str]) -> str:
        for name, text in files.items():
            Path(name).parent.mkdir(parents=True, exist_ok=True)
            Path(name).write_text(text, encoding="utf-8")
        self.git("add", "--all")
        self.git("commit", "--quiet", "--message", "change")
        return self.git("rev-parse", "HEAD")

    def test_commits_on_one_side_each_but_range_on_both(self) -> None:
        self.commit({"crates/cpb/src/lib.rs": "code"})
        head = self.commit({"tests/a.rs": "test"})
        errors = s.range_errors(self.base, head)
        self.assertEqual(len(errors), 1)
        self.assertIn("the range", errors[0])

    def test_one_commit_on_both_sides(self) -> None:
        head = self.commit({"crates/cpb/src/lib.rs": "code", "tools/t.py": "tool"})
        errors = s.range_errors(self.base, head)
        self.assertEqual(len(errors), 2)
        self.assertIn("commit", errors[0])

    def merge(self, branch: str) -> str:
        self.git("merge", "--quiet", "--no-ff", "--no-edit", branch)
        return self.git("rev-parse", "HEAD")

    def test_merge_of_the_base_passes(self) -> None:
        self.git("checkout", "--quiet", "-b", "suite")
        self.commit({"tests/a.rs": "test"})
        self.git("checkout", "--quiet", "-")
        self.commit({"crates/cpb/src/lib.rs": "code"})
        main = self.commit({"Cargo.lock": "lock"})
        self.git("checkout", "--quiet", "suite")
        self.commit({"vectors/v.json": "{}"})
        head = self.merge(main)
        self.assertEqual(s.commit_paths(head, main), [])
        self.assertEqual(s.range_errors(main, head), [])

    def test_merge_bringing_both_sides_from_another_branch_is_refused(self) -> None:
        self.git("checkout", "--quiet", "-b", "other")
        self.commit({"crates/cpb/src/lib.rs": "code"})
        other = self.commit({"tests/a.rs": "test"})
        self.git("checkout", "--quiet", "-")
        self.git("checkout", "--quiet", "-b", "suite")
        self.commit({"tools/t.py": "tool"})
        head = self.merge(other)
        self.assertEqual(s.commit_paths(head, self.base), ["crates/cpb/src/lib.rs", "tests/a.rs"])
        errors = s.range_errors(self.base, head)
        self.assertTrue(any(f"commit {head[: s.SHOWN_DIGITS]}" in error for error in errors))
        self.assertTrue(any("the range" in error for error in errors))

    def test_root_commit_is_judged_by_all_its_files(self) -> None:
        self.assertEqual(s.commit_paths(self.base, self.base), ["README.md"])

    def test_one_side_passes(self) -> None:
        self.commit({"tests/a.rs": "test"})
        head = self.commit({"vectors/v.json": "{}"})
        self.assertEqual(s.range_errors(self.base, head), [])


if __name__ == "__main__":
    unittest.main()

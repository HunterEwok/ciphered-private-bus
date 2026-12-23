# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for check_front_page.py: for every check, a front page it accepts and one it rejects.

Run: python3 -m unittest discover -s .github/scripts -p 'test_check_front_page.py'
"""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_front_page as f

GOALS = """# Goals

## Purpose

The bus connects devices.

It trusts nobody.

*USB 2.0: 1.1.*

## Next

Other text.
"""

README = """# Project

<!-- from docs/goals.md: Purpose -->
The bus connects devices.

It trusts nobody.
<!-- end -->

See [the goals](docs/goals.md) and [the web](https://example.org/x).

| Path | Contents |
|---|---|
| `docs/` | Documents |
"""

ABOUT = 'description = "A bus."\ntopics = ["bus", "formal-verification"]\n'


class FrontPage(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "docs").mkdir()
        (self.root / ".github").mkdir()
        (self.root / "docs" / "goals.md").write_text(GOALS, encoding="utf-8")
        self.write(README, ABOUT)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write(self, readme: str, about: str) -> None:
        (self.root / "README.md").write_text(readme, encoding="utf-8")
        (self.root / ".github" / "about.toml").write_text(about, encoding="utf-8")

    def errors(self, readme: str = README, about: str = ABOUT, remote: dict | None = None) -> list[str]:
        self.write(readme, about)
        return f.check(self.root, remote, files=["README.md", "docs/goals.md"])

    def test_front_page_passes(self):
        self.assertEqual(self.errors(), [])

    def test_missing_path(self):
        self.assertTrue(self.errors(README.replace("| `docs/` |", "| `testdata/` |")))
        self.assertTrue(self.errors(README.replace("(docs/goals.md)", "(docs/none.md)")))

    def test_public_paths(self):
        (self.root / "docs" / "goals.md").write_text(GOALS + "\nVectors are in `testdata/v1.json`.\n", encoding="utf-8")
        self.assertTrue(any("testdata/v1.json" in e for e in self.errors()))
        (self.root / "docs" / "goals.md").write_text(GOALS + "\nSee [the readme](../README.md).\n", encoding="utf-8")
        self.assertEqual(self.errors(), [])

    def test_unchanged_sources_name_paths_of_their_own_repository(self):
        def errors_of(name: str) -> list[str]:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("See `none/at/all` and [the notes](none.md).\n", encoding="utf-8")
            return f.check(self.root, files=["README.md", "docs/goals.md", name])

        for folder in f.UNCHANGED_SOURCE_PREFIXES:
            self.assertEqual(errors_of(f"{folder}README.md"), [])
        self.assertTrue(errors_of("crates/cpb-mldsa-native/README.md"))

    def sparse_checkout_errors(self) -> list[str]:
        """The errors of the repository when a sparse checkout leaves `code/` out of it."""
        (self.root / "code").mkdir()
        (self.root / "code" / "notes.md").write_text("See `none/at/all`.\n", encoding="utf-8")
        for command in (
            ("init", "--quiet"),
            ("add", "--all"),
            ("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--quiet", "--message", "x"),
            ("sparse-checkout", "set", "--no-cone", "/*", "!/code/"),
        ):
            subprocess.run(["git", *command], cwd=self.root, check=True, capture_output=True)
        self.assertFalse((self.root / "code").exists())
        return f.check(self.root)

    def test_sparse_checkout(self):
        self.write(README + "| `code/` | Code |\n\nSee [the notes](code/notes.md).\n", ABOUT)
        self.assertEqual(self.sparse_checkout_errors(), [])

    def test_sparse_checkout_still_finds_a_missing_path(self):
        self.write(README + "\nSee [the notes](code/none.md).\n", ABOUT)
        self.assertTrue(any("code/none.md" in e for e in self.sparse_checkout_errors()))

    def test_file_missing_for_another_reason_is_an_error(self):
        self.assertEqual(len(self.sparse_checkout_errors()), 0)
        (self.root / "docs" / "goals.md").unlink()
        with self.assertRaises(FileNotFoundError):
            f.check(self.root)

    def test_quote_differs(self):
        self.assertTrue(self.errors(README.replace("It trusts nobody.", "It trusts everybody.")))
        self.assertTrue(self.errors(README.replace("docs/goals.md: Purpose", "docs/goals.md: Purposes")))

    def test_about(self):
        self.assertTrue(self.errors(about='description = ""\ntopics = []\n'))
        self.assertTrue(self.errors(about=f'description = "{"x" * (f.MAX_DESCRIPTION_LENGTH + 1)}"\ntopics = []\n'))
        self.assertTrue(self.errors(about='description = "A bus."\ntopics = ["Bus"]\n'))
        self.assertTrue(self.errors(about='description = "A bus."\ntopics = ["bus", "bus"]\n'))

    def test_about_limits(self):
        def about(description: str, topics: list[str]) -> str:
            listed = ", ".join(f'"{topic}"' for topic in topics)
            return f'description = "{description}"\ntopics = [{listed}]\n'

        topics = [f"topic-{number}" for number in range(f.MAX_TOPICS)]
        self.assertEqual(self.errors(about=about("x" * f.MAX_DESCRIPTION_LENGTH, topics)), [])
        self.assertTrue(self.errors(about=about("A bus.", [*topics, "one-more"])))
        self.assertTrue(self.errors(about=about("A bus.", ["x" * 51])))

    def test_remote(self):
        shown = {"description": "A bus.", "topics": ["formal-verification", "bus"]}
        self.assertEqual(self.errors(remote=shown), [])
        self.assertTrue(self.errors(remote={**shown, "description": "Another bus."}))
        self.assertTrue(self.errors(remote={**shown, "topics": ["bus"]}))

    def test_repository_front_page(self):
        self.assertEqual(f.check(), [])


if __name__ == "__main__":
    unittest.main()

# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for check_required_jobs.py: small workflows that pass, and each way a job could fail unseen.

Run: python3 -m unittest discover -s .github/scripts -p 'test_check_required_jobs.py'
"""

import contextlib
import io
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_required_jobs as c

ENTRY = """
name: ci

on:
  push:
    branches: ["main"]
  pull_request:

jobs:
  changes:
    name: changes  # what has changed
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "one: two"

  rust:
    uses: ./.github/workflows/rust.yml

  model:
    needs: changes
    if: needs.changes.outputs.model == 'true'
    uses: ./.github/workflows/model.yml

  ci-ok:
    name: ci-ok
    needs:
      - changes
      - rust
      - model
    if: always()
    runs-on: ubuntu-latest
"""
CALLED = """
on:
  workflow_call:

jobs:
  test:
    name: test
    runs-on: ubuntu-latest
    steps:
      - run: cargo test
"""
NIGHTLY = """
on:
  schedule:
    - cron: "43 2 * * *"

jobs:
  fuzz:
    runs-on: ubuntu-latest
"""
HYGIENE = """
on:
  pull_request:
    types: [opened, edited]

jobs:
  hygiene:
    runs-on: ubuntu-latest
"""
PARTS = ("model",)


class RequiredJobsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.texts = {
            "ci.yml": ENTRY,
            "rust.yml": CALLED,
            "model.yml": CALLED,
            "nightly.yml": NIGHTLY,
            "hygiene.yml": HYGIENE,
        }

    def change(self, file: str, old: str, new: str) -> None:
        self.assertEqual(self.texts[file].count(old), 1)
        self.texts[file] = self.texts[file].replace(old, new)

    def found(self) -> list[str]:
        return c.problems({name: c.read_workflow(text) for name, text in self.texts.items()}, PARTS)

    def assert_finds(self, *expected: str) -> None:
        found = self.found()
        self.assertEqual(len(found), len(expected), found)
        for line, part in zip(found, expected, strict=True):
            self.assertIn(part, line)

    def test_workflows_in_order_pass(self) -> None:
        self.assertEqual(self.found(), [])

    def test_a_job_the_last_one_does_not_wait_for_is_found(self) -> None:
        self.change("ci.yml", "      - rust\n", "")
        self.assert_finds("does not wait for the job rust")

    def test_a_new_workflow_for_pull_requests_is_found(self) -> None:
        for event in ("pull_request", "pull_request_target"):
            with self.subTest(event):
                self.texts["new.yml"] = CALLED.replace(c.CALL_EVENT, event)
                self.assert_finds("new.yml starts for a pull request by itself")

    def test_a_workflow_nobody_calls_is_found(self) -> None:
        self.texts["new.yml"] = CALLED
        self.assert_finds("no workflow calls it")

    def test_a_call_of_a_workflow_that_is_not_there_is_found(self) -> None:
        del self.texts["rust.yml"]
        self.assert_finds("rust.yml is called, but")

    def test_another_event_or_a_filter_of_the_entry_is_found(self) -> None:
        changes = (
            ('branches: ["main"]', 'branches: ["main", "work"]'),
            ("  pull_request:\n", '  pull_request:\n    paths: ["crates/**"]\n'),
            ("  pull_request:\n", "  pull_request:\n  workflow_dispatch:\n"),
        )
        for old, new in changes:
            with self.subTest(new):
                self.texts["ci.yml"] = ENTRY
                self.change("ci.yml", old, new)
                self.assert_finds("for nothing else")

    def test_a_last_job_that_can_be_skipped_is_found(self) -> None:
        finding = "a job that is skipped counts as passed"
        self.change("ci.yml", "if: always()", "if: ${{ !cancelled() }}")
        self.assert_finds(finding, "the job ci-ok of ci.yml has a condition")
        self.texts["ci.yml"] = ENTRY.replace("    if: always()\n", "")
        self.assert_finds(finding)

    def test_another_job_with_the_name_of_the_last_is_found(self) -> None:
        self.change("nightly.yml", "  fuzz:\n", '  fuzz:\n    name: "ci-ok"\n')
        self.assert_finds("and no other, has to have the name")

    def test_a_condition_without_a_part_is_found(self) -> None:
        self.change("ci.yml", "  rust:\n", "  rust:\n    if: github.event_name == 'push'\n")
        self.change("rust.yml", "    name: test\n", "    name: test\n    if: github.ref_type == 'tag'\n")
        self.assert_finds("the job rust of ci.yml", "the job test of rust.yml")

    def test_a_failure_that_is_hidden_is_found(self) -> None:
        for old, new in (
            ("    name: test\n", "    name: test\n    continue-on-error: true\n"),
            ("cargo test\n", "cargo test\n        continue-on-error: true\n"),
            ("- run", "- continue-on-error: true\n        run"),
        ):
            with self.subTest(new):
                self.texts["rust.yml"] = CALLED
                self.change("rust.yml", old, new)
                self.assert_finds("rust.yml has continue-on-error")

    def test_a_workflow_called_by_a_called_one_is_checked_too(self) -> None:
        self.change("rust.yml", "    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test\n", "")
        self.texts["rust.yml"] += "    uses: ./.github/workflows/deep.yml\n"
        self.texts["deep.yml"] = CALLED.replace("    name: test\n", "    if: false\n")
        self.assert_finds("the job test of deep.yml")

    def test_a_repository_without_the_entry_or_the_last_job_is_found(self) -> None:
        self.change("ci.yml", "  ci-ok:\n", "  other:\n")
        self.assertIn("ci.yml has no job ci-ok", self.found())
        del self.texts["ci.yml"]
        self.assert_finds("there is no ci.yml")


class ReaderTest(unittest.TestCase):
    def test_every_way_to_write_a_list_of_names_is_read(self) -> None:
        for text in ("    needs: [one, two]\n", "    needs:\n      - one\n      - two  # and three\n"):
            with self.subTest(text):
                workflow = c.read_workflow(CALLED + text)
                self.assertEqual(workflow.jobs["test"]["needs"].names(), ["one", "two"])

    def test_a_form_that_is_not_read_is_refused(self) -> None:
        for text in (
            CALLED.replace("on:\n  workflow_call:\n", "on: pull_request\n"),
            CALLED.replace("on:\n", '"on":\n'),
            CALLED.replace("  test:\n", "  test: {if: false}\n   other:\n"),
            CALLED.replace("    name: test\n", "    'if': false\n"),
            CALLED.replace("    name: test\n", "    name: test\n    name: test\n"),
        ):
            with self.subTest(text), self.assertRaises(c.ReadError):
                c.read_workflow(text)


class RepositoryTest(unittest.TestCase):
    def test_the_workflows_of_this_repository_pass(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as printed:
            self.assertEqual(c.main(), 0, printed.getvalue())


if __name__ == "__main__":
    unittest.main()

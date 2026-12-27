# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for ci_parts.py: which parts run after a change, in a small repository, and which results of the jobs
let a run pass.

Run: python3 -m unittest discover -s .github/scripts -p 'test_ci_parts.py'
"""

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import ci_parts as c

MODEL, REHEARSAL = "model", "rehearsal"
PARTS = """
[part.model]
paths = ["models/keys/", "check.yml"]
[part.rehearsal]
only_in_a_pull_request = true
paths = ["release.toml"]
"""
# The script that tries an archive of a release, the programs in C it builds, and the file they read.
RUN_IN_A_REHEARSAL = (
    ".github/scripts/try_archive.sh",
    "crates/cpb-application-protocols-ffi/c/link_check.c",
    "crates/cpb-ffi/c/link_check.c",
    "crates/cpb-ffi/testdata/group-of-four.bin",
)
NO_COMMIT = "0" * 40
NAMELESS = ("-c", "user.name=Test", "-c", "user.email=test@example.org", "-c", "core.hooksPath=/dev/null")


class SmallRepository(unittest.TestCase):
    """A repository with a branch, whose base has gone on since."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.enterContext(mock.patch.object(c, "ROOT", self.root))
        self.git("init", "--quiet", "--initial-branch=main")
        self.commit(".github/changes.toml", PARTS)
        self.commit("models/keys/first.txt", "one\n")
        self.git("branch", "work")

    def git(self, *arguments: str) -> None:
        subprocess.run(["git", *NAMELESS, *arguments], cwd=self.root, check=True, capture_output=True)

    def commit(self, name: str, text: str) -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        self.git("add", "--all")
        self.git("commit", "--quiet", f"--message=Change {name}")

    def changed(self, base: str = "main", event: str = c.PULL_REQUEST) -> dict[str, str]:
        printed = io.StringIO()
        with mock.patch.dict("os.environ", {c.EVENT_VARIABLE: event}), contextlib.redirect_stdout(printed):
            self.assertEqual(c.main(["changed", base, "HEAD"]), 0)
        return dict(line.split("=") for line in printed.getvalue().splitlines())


class ChangedTest(SmallRepository):
    def setUp(self) -> None:
        super().setUp()
        self.git("switch", "--quiet", "work")

    def test_a_file_below_a_folder_of_the_part_counts(self) -> None:
        self.commit("models/keys/new/second.txt", "two\n")
        self.assertEqual(self.changed(), {MODEL: c.CHANGED, REHEARSAL: c.UNCHANGED})

    def test_a_file_with_a_longer_name_does_not_count(self) -> None:
        self.commit("release.toml.old", "\n")
        self.commit("models/keys.txt", "\n")
        self.assertEqual(self.changed(), {MODEL: c.UNCHANGED, REHEARSAL: c.UNCHANGED})

    def test_a_file_moved_out_of_the_part_counts(self) -> None:
        self.git("mv", "models/keys/first.txt", "first.txt")
        self.git("commit", "--quiet", "--message=Move a file")
        self.assertEqual(self.changed()[MODEL], c.CHANGED)

    def test_what_changed_in_the_base_since_does_not_count(self) -> None:
        self.git("switch", "--quiet", "main")
        self.commit("models/keys/first.txt", "changed\n")
        self.git("switch", "--quiet", "work")
        self.commit("other.txt", "\n")
        self.assertEqual(self.changed()[MODEL], c.UNCHANGED)

    def test_a_rehearsal_runs_only_in_a_pull_request(self) -> None:
        self.commit("release.toml", "\n")
        self.assertEqual(self.changed()[REHEARSAL], c.CHANGED)
        self.assertEqual(self.changed(event="push")[REHEARSAL], c.UNCHANGED)

    def test_every_part_runs_when_the_base_is_not_known(self) -> None:
        self.assertEqual(self.changed(base=NO_COMMIT), {MODEL: c.CHANGED, REHEARSAL: c.CHANGED})


class ResultTest(unittest.TestCase):
    def needs(self, said: str = c.UNCHANGED, **results: str) -> dict[str, dict[str, object]]:
        """The context `needs` of a run where everything passed but the jobs named."""
        found = {name: {"result": c.PASSED, "outputs": {}} for name in (c.CHANGES_JOB, MODEL, "rust")}
        found[c.CHANGES_JOB]["outputs"] = {MODEL: said}
        for name, outcome in results.items():
            found[name]["result"] = outcome
        return found

    def assert_failures(self, needs: dict[str, dict[str, object]], expected: list[str]) -> None:
        self.assertEqual(c.failures(needs, [MODEL]), expected)

    def test_a_run_passes_when_every_job_passed(self) -> None:
        self.assert_failures(self.needs(), [])

    def test_a_part_that_did_not_change_may_be_left_out(self) -> None:
        self.assert_failures(self.needs(model=c.SKIPPED), [])

    def test_a_part_that_changed_may_not_be_left_out(self) -> None:
        self.assert_failures(self.needs(c.CHANGED, model=c.SKIPPED), ["model: skipped"])

    def test_no_other_job_may_be_left_out(self) -> None:
        self.assert_failures(self.needs(rust=c.SKIPPED), ["rust: skipped"])

    def test_a_job_that_failed_or_was_cancelled_fails_the_run(self) -> None:
        for outcome in ("failure", "cancelled"):
            with self.subTest(outcome):
                self.assert_failures(self.needs(rust=outcome), [f"rust: {outcome}"])
                self.assert_failures(self.needs(model=outcome), [f"model: {outcome}"])

    def test_a_job_that_is_not_required_does_not_fail_the_run(self) -> None:
        for outcome in ("failure", "cancelled", c.SKIPPED):
            with self.subTest(outcome):
                needs = self.needs(rust=outcome)
                self.assertEqual(c.failures(needs, [MODEL], ["rust"]), [])
                self.assertEqual(c.warnings(needs, ["rust"]), [f"rust: {outcome}, which does not fail the run"])
        self.assertEqual(c.warnings(self.needs(), ["rust"]), [])
        self.assertEqual(c.failures(self.needs(model="failure"), [MODEL], ["rust"]), ["model: failure"])

    def test_nothing_may_be_left_out_when_the_changes_are_not_known(self) -> None:
        needs = self.needs(changes="failure", model=c.SKIPPED)
        needs[c.CHANGES_JOB]["outputs"] = {}
        self.assert_failures(needs, ["changes: failure", "model: skipped"])

    def status(self, needs: dict[str, dict[str, object]], spared: tuple[str, ...] = ()) -> tuple[int, str]:
        """The status of the program and what it prints for a run, with the jobs that are not required."""
        printed = io.StringIO()
        with (
            mock.patch.dict("os.environ", {c.NEEDS_VARIABLE: json.dumps(needs)}),
            mock.patch.object(c, "parts", return_value={MODEL: {}}),
            mock.patch.object(c, "not_required", return_value=dict.fromkeys(spared, "a reason")),
            contextlib.redirect_stdout(printed),
        ):
            return c.main(["result"]), printed.getvalue()

    def test_the_status_of_the_program_is_that_of_the_run(self) -> None:
        for needs, status in ((self.needs(), 0), (self.needs(rust="failure"), 1), ({}, 1)):
            with self.subTest(status=status):
                self.assertEqual(self.status(needs)[0], status)

    def test_a_failed_job_that_is_not_required_only_gives_a_warning(self) -> None:
        status, printed = self.status(self.needs(rust="failure"), spared=("rust",))
        self.assertEqual(status, 0)
        self.assertIn("::warning::rust: failure", printed)
        self.assertNotIn("::error::", printed)

    def test_the_last_job_has_to_wait_for_a_job_that_is_not_required(self) -> None:
        status, printed = self.status(self.needs(), spared=("links",))
        self.assertEqual(status, 1)
        self.assertIn("::error::links:", printed)


class RepositoryTest(unittest.TestCase):
    def test_every_path_of_the_parts_exists(self) -> None:
        for name, part in c.parts().items():
            for path in part["paths"]:
                with self.subTest(part=name, path=path):
                    self.assertEqual((c.ROOT / path).is_dir(), path.endswith("/"))
                    self.assertTrue((c.ROOT / path).exists())

    def test_what_a_rehearsal_runs_starts_one(self) -> None:
        for path in RUN_IN_A_REHEARSAL:
            with self.subTest(path):
                self.assertTrue((c.ROOT / path).is_file())
                self.assertTrue(c.has_changed(c.parts()["release-rehearsal"], [path], c.PULL_REQUEST))


if __name__ == "__main__":
    unittest.main()

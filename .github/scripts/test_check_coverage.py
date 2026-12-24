# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of check_coverage.py on a small repository: what is counted, and each reason to refuse.

Run: python3 -m unittest discover -s .github/scripts -p 'test_check_coverage.py'
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_coverage as c
import check_test_layout

PATTERNS = """name: configuration
paths-ignore:
  - crates/**/tests.rs
  - crates/**/unit_*.rs
  - crates/**/*_tests.rs
"""
FLOORS = """[least_lines_percent]
core = 90
interface = 80

[not_measured]
other = "not built"
"""
CRATES = ("core", "interface", "other")
# Exactly the floor of each crate, and tests that a wrong count would add to them.
AT_THE_FLOORS = {
    "crates/core/src/lib.rs": (45, 50),
    "crates/core/src/device/state.rs": (45, 50),
    "crates/core/src/unit_state.rs": (900, 900),
    "crates/interface/src/lib.rs": (80, 100),
    "crates/interface/src/group_tests.rs": (0, 700),
    "crates/interface/src/group_tests/with_host.rs": (0, 700),
}


class RepositoryTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.report = self.root / "report.json"
        self.write(check_test_layout.CONFIG, PATTERNS)
        self.write(c.FLOORS, FLOORS)
        for crate in CRATES:
            self.write(Path("crates") / crate / "Cargo.toml", "")
        self.write_report(AT_THE_FLOORS)

    def write(self, path: Path, text: str) -> None:
        (self.root / path).parent.mkdir(parents=True, exist_ok=True)
        (self.root / path).write_text(text, encoding="utf-8")

    def write_report(self, files: dict[str, tuple[int, int]], report: Path | None = None) -> None:
        entries = [
            {"filename": str(self.root / path), "summary": {"lines": {"covered": covered, "count": count}}}
            for path, (covered, count) in files.items()
        ]
        (report or self.report).write_text(json.dumps({"data": [{"files": entries}]}), encoding="utf-8")

    def run_check(self, *options: str) -> tuple[int, str, str]:
        """The exit status, what is printed, and the errors."""
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            status = c.main([str(self.report), *options], self.root)
        return status, output.getvalue(), errors.getvalue()

    def assert_refused(self, reason: str) -> None:
        status, _, errors = self.run_check()
        self.assertEqual(status, 1)
        self.assertIn(reason, errors)


class LinesTest(RepositoryTest):
    def test_crates_at_their_floors_pass_and_tests_are_not_counted(self) -> None:
        status, output, errors = self.run_check()
        self.assertEqual((status, errors), (0, ""))
        self.assertIn("| core | 90 | 100 | 90.00 | 90 |", output)
        self.assertIn("| interface | 80 | 100 | 80.00 | 80 |", output)
        self.assertNotIn("tests", output)

    def test_one_line_below_the_floor_fails_and_says_how_many_are_needed(self) -> None:
        self.write_report({**AT_THE_FLOORS, "crates/core/src/lib.rs": (44, 50)})
        self.assert_refused("core: the tests reach 89 of 100 lines, 89.00 %, below its floor of 90 %: 1 lines more")

    def test_a_share_that_rounds_up_to_the_floor_fails(self) -> None:
        self.write_report({**AT_THE_FLOORS, "crates/core/src/lib.rs": (899_954, 1_000_000)})
        self.assert_refused("below its floor of 90 %")

    def test_a_crate_that_is_not_in_the_report_fails(self) -> None:
        self.write_report({path: lines for path, lines in AT_THE_FLOORS.items() if "interface" not in path})
        self.assert_refused("interface has a floor, and the reports have no line of it")

    def test_the_files_with_the_most_lines_missed_come_first(self) -> None:
        self.write_report({**AT_THE_FLOORS, "crates/core/src/device/state.rs": (4500, 5000)})
        _, output, _ = self.run_check()
        self.assertLess(output.index("device/state.rs"), output.index("interface/src/lib.rs"))

    def test_the_tables_are_added_to_the_summary(self) -> None:
        summary = self.root / "summary.md"
        summary.write_text("before\n", encoding="utf-8")
        _, output, _ = self.run_check("--summary", str(summary))
        self.assertEqual(summary.read_text(encoding="utf-8") + "\n", f"before\n{output}")


class FloorsTest(RepositoryTest):
    def test_a_new_crate_needs_a_floor_or_a_reason(self) -> None:
        self.write(Path("crates/fresh/Cargo.toml"), "")
        self.assert_refused("fresh has no floor, and no reason why it is not measured")

    def test_a_floor_below_the_least_one_is_refused(self) -> None:
        self.write(c.FLOORS, FLOORS.replace("interface = 80", "interface = 79"))
        self.assert_refused("the floor of interface, 79 %, is below 80 %")

    def test_a_floor_of_no_crate_is_refused(self) -> None:
        self.write(c.FLOORS, FLOORS.replace("core = 90", "core = 90\ngone = 90"))
        self.assert_refused("gone is no crate of crates/")

    def test_a_crate_with_a_floor_and_a_reason_is_refused(self) -> None:
        self.write(c.FLOORS, FLOORS.replace("core = 90", "core = 90\nother = 90"))
        self.assert_refused("other has a floor and is named as not measured")

    def test_a_file_of_floors_of_another_form_is_refused(self) -> None:
        for text, reason in (
            (FLOORS.replace("90", "90.5"), "is not a whole number"),
            (FLOORS.replace("not built", " "), "no reason is given"),
            (FLOORS + "[more]\n", "unknown table more"),
            ("[", str(c.FLOORS)),
        ):
            with self.subTest(reason):
                self.write(c.FLOORS, text)
                self.assert_refused(reason)


class ReportTest(RepositoryTest):
    def test_what_is_no_report_is_refused(self) -> None:
        for text in ("", "{}", '{"data": []}', '{"data": [{"files": [{}]}]}', "[1]"):
            with self.subTest(text):
                self.report.write_text(text, encoding="utf-8")
                self.assert_refused("is not a report of cargo llvm-cov --json")

    def test_two_reports_are_counted_together(self) -> None:
        second = self.root / "second.json"
        self.write_report({path: lines for path, lines in AT_THE_FLOORS.items() if "interface" not in path})
        self.write_report({path: lines for path, lines in AT_THE_FLOORS.items() if "interface" in path}, second)
        status, output, _ = self.run_check(str(second))
        self.assertEqual(status, 0)
        self.assertIn("| all | 170 | 200 | 85.00 | none |", output)

    def test_a_file_in_two_reports_is_refused(self) -> None:
        second = self.root / "second.json"
        self.write_report({"crates/core/src/lib.rs": (50, 50)}, second)
        status, _, errors = self.run_check(str(second))
        self.assertEqual(status, 1)
        self.assertIn("another report has crates/core/src/lib.rs too", errors)

    def test_a_report_of_another_folder_is_refused(self) -> None:
        self.write_report({**AT_THE_FLOORS, "/elsewhere/crates/core/src/lib.rs": (1, 1)})
        self.assert_refused("is not under")


class RealRepositoryTest(unittest.TestCase):
    def test_the_file_of_floors_names_every_crate(self) -> None:
        self.assertEqual(c.errors_of_floors(c.read_floors(c.ROOT), c.crates_of(c.ROOT)), [])

    def test_the_patterns_tell_tests_from_code(self) -> None:
        patterns = check_test_layout.read_patterns((c.ROOT / check_test_layout.CONFIG).read_text(encoding="utf-8"))
        tests = sorted((c.ROOT / "crates" / "cpb-ffi" / "src").glob("*_tests/*.rs"))
        self.assertTrue(tests)
        for path in tests:
            self.assertTrue(c.is_test_file(PurePosixPath(path.relative_to(c.ROOT).as_posix()), patterns), path)
        self.assertFalse(c.is_test_file(PurePosixPath("crates/cpb-ffi/src/lib.rs"), patterns))


if __name__ == "__main__":
    unittest.main()

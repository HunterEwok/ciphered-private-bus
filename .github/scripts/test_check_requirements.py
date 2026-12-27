# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of check_requirements.py on small rules of a format and a small interface."""

from __future__ import annotations

import copy
import unittest

import check_requirements as r

FORMAT = """# Format

### 3.5. Reading a Message

### 7.4. Host Line

### C.3. Transitions
"""

RULES = {
    "topics": {
        "reading_a_message": {
            "section": "3.5",
            "faults": [
                {"id": "R-001", "says": "A `kind` it does not know."},
                {"id": "R-002", "says": "A signature that does not verify (`host_line`)."},
            ],
            "rules": [
                {"id": "F-001", "says": "A device MUST discard a message that:", "any": ["It cannot read."]},
                {
                    "id": "R-003",
                    "says": "The bus has no error messages: a device that discards a message sends nothing.",
                },
                {"says": "A message has a header."},
            ],
        },
        "host_line": {
            "section": "7.4",
            "before_checks": {"id": "R-004", "says": "The receiver checks it in this order:"},
            "checks": [
                {"id": "R-005", "says": "The signature verifies."},
                {"id": "R-006", "says": "The line leads to the root."},
            ],
        },
    },
    "states": {"new_device": {"name": "New device"}, "stopped": {"name": "Stopped"}},
    "outcomes": [
        {"id": "T-001", "states": ["new_device", "stopped"], "inputs": ["group_closure", "host_line"]},
        {"id": "T-002", "states": ["stopped"], "inputs": ["startup"]},
    ],
}

API = """# Interface

### 2.4. Threads

An application MUST NOT call one object from two threads at once.
"""

TABLE = {
    "keyword": [
        {
            "id": "F-001",
            "document": "format",
            "section": "3.5",
            "phrase": "MUST discard a message",
            "party": "core",
            "tests": ["tests/reading.rs::discards_unknown_kind"],
        },
        {
            "id": "A-001",
            "document": "api",
            "section": "2.4",
            "phrase": "from two threads",
            "party": "application",
            "tests": [],
            "outside": "the application keeps it",
        },
    ],
    "receiver_check": [
        {"id": "R-001", "section": "3.5", "phrase": "a `kind` it does not know", "tests": []},
        {"id": "R-002", "section": "3.5", "phrase": "signature that does not verify (Section 7.4)", "tests": []},
        {"id": "R-003", "section": "3.5", "phrase": "The bus has no error messages", "tests": []},
        {"id": "R-004", "section": "7.4", "phrase": "The receiver checks it in this order", "tests": []},
        {"id": "R-005", "section": "7.4", "phrase": "The signature verifies.", "tests": []},
        {"id": "R-006", "section": "7.4", "phrase": "leads to the root", "tests": []},
    ],
    "transition": [
        {"id": "T-001", "state": "New device, Stopped", "input": "`group_closure`, `host_line`", "tests": []},
        {"id": "T-002", "state": "Stopped", "input": "`startup`", "tests": []},
    ],
}

FILES = {"tests/reading.rs": "/// Requirement: F-001\n#[test]\nfn discards_unknown_kind() {}\n"}


def run(table: dict, files: dict[str, str] | None = None) -> r.Result:
    files = FILES if files is None else files
    return r.check(table, r.load_sources(RULES, FORMAT, API), files, r.citations_in(files))


class SourceTest(unittest.TestCase):
    def test_finds_the_requirements_of_each_kind(self) -> None:
        sources = r.load_sources(RULES, FORMAT, API)
        self.assertEqual(sorted(sources.rules), ["F-001", "R-001", "R-002", "R-003", "R-004", "R-005", "R-006"])
        self.assertEqual(sources.rules["R-005"].section, "7.4")
        self.assertEqual(len(sources.interface), 1)
        self.assertEqual(sources.outcomes["T-001"], ("New device, Stopped", "`group_closure`, `host_line`"))


class TableTest(unittest.TestCase):
    def test_complete_table_has_only_untested_rows(self) -> None:
        result = run(TABLE)
        self.assertEqual(result.errors, [])
        self.assertEqual(len(result.untested), len(TABLE["receiver_check"]) + len(TABLE["transition"]))

    def test_missing_row_is_an_error_and_printed(self) -> None:
        table = copy.deepcopy(TABLE)
        del table["transition"][1]
        result = run(table)
        self.assertTrue(any("no transition row for T-002: Stopped" in error for error in result.errors))
        self.assertTrue(any('state = "Stopped"' in row for row in result.missing))

    def test_missing_statement_is_printed_with_its_identifier(self) -> None:
        table = copy.deepcopy(TABLE)
        del table["receiver_check"][4]
        result = run(table)
        self.assertTrue(any("no receiver_check row for R-005" in error for error in result.errors))
        self.assertTrue(any('id = "R-005"\nsection = "7.4"' in row for row in result.missing))

    def test_phrase_that_the_statement_does_not_say(self) -> None:
        table = copy.deepcopy(TABLE)
        table["receiver_check"][0]["phrase"] = "a kind nobody wrote"
        self.assertTrue(any("R-001 says other words" in error for error in run(table).errors))

    def test_phrase_that_the_interface_does_not_hold(self) -> None:
        table = copy.deepcopy(TABLE)
        table["keyword"][1]["phrase"] = "from three threads"
        self.assertTrue(any("0 requirements of section 2.4" in error for error in run(table).errors))

    def test_section_that_does_not_hold_the_statement(self) -> None:
        table = copy.deepcopy(TABLE)
        table["receiver_check"][4]["section"] = "3.5"
        self.assertTrue(any("R-005 is of section 7.4, not 3.5" in error for error in run(table).errors))

    def test_row_of_no_statement_and_of_no_outcome(self) -> None:
        table = copy.deepcopy(TABLE)
        table["receiver_check"].append(dict(table["receiver_check"][0], id="R-007"))
        table["transition"].append(dict(table["transition"][0], id="T-003"))
        errors = run(table).errors
        self.assertTrue(any("format-rules.toml has no statement R-007" in error for error in errors))
        self.assertTrue(any("format-rules.toml has no outcome T-003" in error for error in errors))

    def test_transition_of_other_states(self) -> None:
        table = copy.deepcopy(TABLE)
        table["transition"][0]["state"] = "New device"
        self.assertTrue(any("T-001 is of the state 'New device, Stopped'" in error for error in run(table).errors))

    def test_second_row_for_one_requirement_of_the_interface(self) -> None:
        table = copy.deepcopy(TABLE)
        table["keyword"].append(dict(table["keyword"][1], id="A-002"))
        self.assertTrue(any("has a second row" in error for error in run(table).errors))

    def test_duplicate_and_wrong_identifiers(self) -> None:
        table = copy.deepcopy(TABLE)
        table["receiver_check"][1]["id"] = "R-001"
        table["transition"][0]["id"] = "X-001"
        errors = run(table).errors
        self.assertTrue(any("is also that of" in error for error in errors))
        self.assertTrue(any("is not T-<number>" in error for error in errors))

    def test_document_prefix(self) -> None:
        table = copy.deepcopy(TABLE)
        table["keyword"][1]["id"] = "F-002"
        self.assertTrue(any("a row of api has the prefix A-" in error for error in run(table).errors))

    def test_application_requirement_needs_a_reason(self) -> None:
        table = copy.deepcopy(TABLE)
        del table["keyword"][1]["outside"]
        self.assertTrue(any("says in no outside" in error for error in run(table).errors))

    def test_tests_and_reason_together(self) -> None:
        table = copy.deepcopy(TABLE)
        table["keyword"][0]["outside"] = "cannot be seen"
        self.assertTrue(any("also says it is outside" in error for error in run(table).errors))

    def test_a_row_that_awaits_its_test(self) -> None:
        table = copy.deepcopy(TABLE)
        table["keyword"][0]["tests"] = []
        table["keyword"][0]["awaits"] = "a sender the tests do not have"
        result = run(table)
        self.assertNotIn("F-001", " ".join(result.untested))
        self.assertEqual(result.awaiting, ["F-001: a sender the tests do not have"])
        self.assertFalse(any("F-001" in error for error in result.errors))

    def test_what_the_tests_do_not_reach_needs_tests(self) -> None:
        table = copy.deepcopy(TABLE)
        table["keyword"][0]["not_reached"] = "a limit no run reaches"
        self.assertFalse(any("do not reach" in error for error in run(table).errors))
        table["keyword"][0]["tests"] = []
        self.assertTrue(any("also says what its tests do not reach" in error for error in run(table).errors))

    def test_awaits_with_tests_or_reason(self) -> None:
        table = copy.deepcopy(TABLE)
        table["keyword"][0]["awaits"] = "a sender the tests do not have"
        table["keyword"][1]["awaits"] = "a sender the tests do not have"
        errors = run(table).errors
        self.assertTrue(any("also says what its test awaits" in error for error in errors))
        self.assertTrue(any("both that it is outside the tests and what its test awaits" in error for error in errors))

    def test_test_that_does_not_exist(self) -> None:
        table = copy.deepcopy(TABLE)
        table["keyword"][0]["tests"] = ["tests/reading.rs::no_such_test", "tests/gone.rs::x", "bad name"]
        errors = run(table).errors
        self.assertTrue(any("defines no test no_such_test" in error for error in errors))
        self.assertTrue(any("names a file that does not exist" in error for error in errors))
        self.assertTrue(any("is not <path>::<function>" in error for error in errors))

    def test_a_helper_function_is_no_test(self) -> None:
        for source, is_test in (
            ("fn discards_unknown_kind() {}\n", False),
            ("#[test]\nfn another() {}\nfn discards_unknown_kind() {}\n", False),
            ('#[test]\n#[ignore = "waits"]\nfn discards_unknown_kind() {}\n', True),
        ):
            errors = run(TABLE, {"tests/reading.rs": source}).errors
            self.assertEqual(any("defines no test discards_unknown_kind" in error for error in errors), not is_test)

    def test_citation_of_an_unknown_row(self) -> None:
        files = dict(FILES, **{"tools/vectors.py": "# Requirement: R-099\ndef make() -> None: ...\n"})
        errors = run(TABLE, files).errors
        self.assertTrue(any("tools/vectors.py:1: cites R-099" in error for error in errors))

    def test_citation_of_a_section_that_does_not_exist(self) -> None:
        source = 'step("api.md 2.4, 2.9, format 3.5 to 7.4 and 7.5"); // `api.md` C.3; format C.3, 3.5'
        sections = r.load_sources(RULES, FORMAT, API).sections
        errors = r.unknown_sections({"tests/reading.rs": source}, sections)
        self.assertEqual(
            [error.split(", a section")[0] for error in errors],
            [
                "tests/reading.rs:1: cites api.md 2.9",
                "tests/reading.rs:1: cites format 7.5",
                "tests/reading.rs:1: cites api.md C.3",
            ],
        )

    def test_unknown_kind_and_field(self) -> None:
        table = copy.deepcopy(TABLE)
        table["other"] = []
        table["transition"][0]["note"] = "x"
        errors = run(table).errors
        self.assertTrue(any("unknown kind of row [[other]]" in error for error in errors))
        self.assertTrue(any("unknown field note" in error for error in errors))


if __name__ == "__main__":
    unittest.main()

# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of check_protocol_requirements.py."""

import copy
import tomllib
import unittest

import check_protocol_requirements as checker

DOCUMENT = """# Protocols

## 2. Rules

A device MUST answer. The other device discards what it does not know. This sentence says nothing.

### 2.1. More Rules

A device MAY wait.

### 3.5. Outcomes

| Outcome | When |
| --- | --- |
| response | it arrived |
| error | something else arrived |

## 8. After the Rules

A device discards nothing here.

## Appendix A. Examples

### A.1. First

An example.

## Appendix B. Failures

| Event | What Happens |
| --- | --- |
| A packet is lost. | It is sent again. |
"""

TEST_PATH = "tests/application-protocols/tests/bytes.rs"
TEST_FILE = """/// A test.
///
/// Requirement: P-001
#[test]
#[ignore = "needs a library"]
fn a_test() {
    // application-protocols.md 2.1, B
}
"""
FILES = {TEST_PATH: TEST_FILE}
TEST = f"{TEST_PATH}::a_test"

TABLE = f"""
[[keyword]]
id = "P-001"
section = "2"
phrase = "A device MUST answer."
tests = ["{TEST}"]

[[keyword]]
id = "P-002"
section = "2.1"
phrase = "A device MAY wait."
party = "application"
tests = []
outside = "The application waits."

[[statement]]
id = "S-001"
section = "2"
phrase = "The other device discards what it does not know."
tests = ["{TEST}"]

[[table_row]]
id = "L-001"
section = "3.5"
first_cell = "response"
tests = ["{TEST}"]

[[table_row]]
id = "L-002"
section = "3.5"
first_cell = "error"
tests = ["{TEST}"]

[[table_row]]
id = "L-003"
section = "B"
first_cell = "A packet is lost."
tests = ["{TEST}"]

[[example]]
id = "E-001"
section = "A.1"
tests = ["{TEST}"]
"""


class CheckTest(unittest.TestCase):
    def setUp(self) -> None:
        self.table = tomllib.loads(TABLE)
        self.files = copy.copy(FILES)

    def result(self) -> checker.Result:
        return checker.check(self.table, DOCUMENT, self.files)

    def assert_error(self, part: str) -> None:
        errors = self.result().errors
        self.assertTrue(any(part in error for error in errors), f"{part!r} is not in {errors}")

    def test_a_whole_table_passes(self) -> None:
        result = self.result()
        self.assertEqual((result.errors, result.untested, result.missing), ([], [], []))

    def test_every_kind_of_requirement_needs_a_row(self) -> None:
        for kind in checker.FIELDS:
            with self.subTest(kind=kind):
                table = tomllib.loads(TABLE)
                del table[kind]
                result = checker.check(table, DOCUMENT, {})
                self.assertTrue(result.missing)
                self.assertTrue(all(row.startswith(f"[[{kind}]]") for row in result.missing))
                self.assertTrue(all(tomllib.loads(row) for row in result.missing))

    def test_a_row_whose_requirement_changed_is_found(self) -> None:
        self.table["keyword"][0]["phrase"] = "A device MUST NOT answer."
        self.assert_error("0 requirements of section 2 fit it")
        self.assert_error("no keyword row for 2: A device MUST answer.")

    def test_an_empty_phrase_fits_nothing(self) -> None:
        self.table["statement"][0]["phrase"] = ""
        self.assert_error("0 requirements of section 2 fit it")

    def test_a_requirement_has_one_row(self) -> None:
        self.table["table_row"][1]["first_cell"] = "response"
        self.assert_error("its requirement has a second row")

    def test_an_identifier_has_the_prefix_of_its_kind_and_one_row(self) -> None:
        self.table["example"][0]["id"] = "P-001"
        self.assert_error("is not E-<three digits>")
        self.assert_error("the identifier has a second row")

    def test_unknown_kinds_fields_and_parties_are_found(self) -> None:
        self.table["paragraph"] = [{}]
        self.table["keyword"][0]["test"] = "a_test"
        self.table["statement"][0]["party"] = "nobody"
        self.assert_error("unknown kind of row [[paragraph]]")
        self.assert_error("unknown field test")
        self.assert_error("the party 'nobody' is none of")

    def test_a_requirement_on_somebody_else_says_why_no_test_checks_it(self) -> None:
        for party in ("application", "designer"):
            with self.subTest(party=party):
                self.table["keyword"][1] |= {"party": party, "outside": ""}
                self.assert_error(f"a requirement on the {party} says in no outside")

    def test_a_row_without_a_test_is_listed(self) -> None:
        self.table["example"][0]["tests"] = []
        self.assertEqual(len(self.result().untested), 1)

    def test_a_test_that_does_not_exist_is_found(self) -> None:
        self.table["example"][0]["tests"] = [f"{TEST_PATH}::another_test"]
        self.assert_error("defines no test another_test")

    def test_a_citation_of_no_row_or_section_is_found(self) -> None:
        self.files[TEST_PATH] += "/// Requirement: P-009\n// application-protocols.md 2.1 and 2.9\n"
        self.assert_error("cites P-009, which no row")
        self.assert_error("cites section 2.9, which")

    def test_other_tests_cite_the_rows_of_their_own_table(self) -> None:
        self.files["tests/conformance/tests/other.rs"] = "/// Requirement: F-001\n"
        self.assertEqual(self.result().errors, [])

    def test_only_rules_state_requirements_without_a_key_word(self) -> None:
        texts = [requirement.text for requirement in checker.requirements_of(DOCUMENT)]
        self.assertNotIn("A device discards nothing here.", texts)
        self.assertNotIn("This sentence says nothing.", texts)


if __name__ == "__main__":
    unittest.main()

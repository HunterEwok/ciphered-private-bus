# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for check_format.py: the document passes, and each check catches a change.

Run: python3 -m unittest discover -s .github/scripts
"""

import sys
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_format as c


class References(unittest.TestCase):
    def test_section_references(self):
        found = [
            m.group(2) for m in c.REF_RE.finditer("see Section 4.3 and Section 4.4, Sections 9.6-9.8, Appendix A.1")
        ]
        self.assertEqual(found, ["4.3", "4.4", "9.6-9.8", "A.1"])

    def test_references_are_not_links_or_tables(self):
        self.assertEqual(
            c.REFERENCE.findall("[RFC8446], [FIPS180-4] and [AEAD-LIMITS]; [API](api.md), `[limits]`"),
            ["RFC8446", "FIPS180-4", "AEAD-LIMITS"],
        )


class Pointers(unittest.TestCase):
    def test_names_by_what_they_are(self):
        text = "\nWhat `it` is for.\n\n*Types:* `A`,\n`B`. *Topics:* `a`. *Tables:* `[limits]`, `[[outcomes]]`.\n"
        self.assertEqual(
            c.pointers(text), {"Types": ["A", "B"], "Topics": ["a"], "Tables": ["[limits]", "[[outcomes]]"]}
        )

    def test_a_section_without_data(self):
        self.assertEqual(c.pointers("\nWhat `it` is for.\n"), {})

    def test_tables(self):
        data = {"limits": {"Nfail": {}}, "outcomes": [{}]}
        for name in ("[limits]", "[limits.Nfail]", "[[outcomes]]"):
            self.assertTrue(c.has_table(data, name), name)
        for name in ("[lengths]", "[limits.Nseal]", "[outcomes]", "[[limits]]", "limits"):
            self.assertFalse(c.has_table(data, name), name)


@unittest.skipUnless(c.DOC.exists(), "docs/spec/format.md is not present")
class Document(unittest.TestCase):
    """The checks on the document itself."""

    @classmethod
    def setUpClass(cls):
        cls.text = c.DOC.read_text(encoding="utf-8")
        cls.data = tomllib.loads(c.DATA.read_text(encoding="utf-8"))
        cls.rules = tomllib.loads(c.RULES.read_text(encoding="utf-8"))
        cls.bus = c.BUS_MODEL.read_text(encoding="utf-8")

    def errors(self, text: str) -> list[str]:
        return c.document_errors(text, self.data, self.rules, self.bus)

    def expect(self, old: str, new: str, phrase: str) -> None:
        self.assertIn(old, self.text)
        found = self.errors(self.text.replace(old, new, 1))
        self.assertTrue(any(phrase in e for e in found), f"{phrase!r} is not in {found}")

    def test_document_passes(self):
        self.assertEqual(self.errors(self.text), [])

    def test_the_program_passes(self):
        self.assertEqual(c.main([]), 0)

    def test_contents(self):
        self.expect("  - 9.11. State Request Packet\n", "", "Contents: lists '9.12.")
        self.expect("### 9.12. Packets Without", "### 9.12. Packets Lacking", "the heading is '9.12. Packets Lacking")
        self.expect("## Appendix C. Device States (normative)", "## Appendix C. Device States", "Contents: lists")

    def test_section_that_does_not_exist(self):
        self.expect("\n## 2.", "\nSee Section 99.9.\n\n## 2.", "reference to Section 99.9")

    def test_reference_that_is_not_listed(self):
        self.expect("- [RFC9058] ", "- [RFC1] ", "format.toml cites [RFC9058]")

    def test_type_and_topic_of_another_section(self):
        self.expect("*Types:* `HostLine`.", "*Types:* `KeyNotInGroup`.", "Section 7.4 does not name the type HostLine")
        self.expect("*Types:* `HostLine`.", "*Types:* `KeyNotInGroup`.", "Section 7.4 names the type KeyNotInGroup")
        self.expect("*Topics:* `tail`.", "*Topics:* `tails`.", "Section 3.3 names the topic tails")

    def test_section_of_a_topic_without_a_heading(self):
        self.expect("### 3.3. Length", "### 3.7. Length", "Section 3.3 of the topic tail does not exist")

    def test_table_that_does_not_exist_and_table_that_no_section_names(self):
        self.expect("*Tables:* `[states]`.", "*Tables:* `[state]`.", "Section C.1 names the table [state]")
        self.expect("*Tables:* `[states]`.", "*Tables:* `[state]`.", "no section names the table [states]")
        self.expect("`[suites.0x0002]`", "`[suites.0x0001]`", "no section names the table [suites]")

    def test_section_that_does_not_name_its_data(self):
        self.expect("*Tables:* `[quantities]`.\n", "", "Section 13.1 does not name its data")

    def test_section_with_a_table_or_a_structure(self):
        self.expect("*Topics:* `tail`.\n", "*Topics:* `tail`.\n\n```\nuint8 a;\n```\n", "Section 3.3 holds a table")

    def test_requirement_in_the_frame(self):
        self.expect("*Topics:* `tail`.", "A device MUST skip it.\n\n*Topics:* `tail`.", "format.md 3.3: 0 requirements")

    def test_versions_and_precedence(self):
        self.expect("`minor_version = 0`", "`minor_version = 1`", "the document does not say: `major_version")
        self.expect("specification version 1.0.0", "specification version 1.0.1", "specification version 1.0.0")
        self.expect("the data files take precedence", "both are right", "take precedence")

    def test_schema(self):
        data = c.format_data.read(c.DATA)
        self.assertEqual(c.schema_errors(c.SCHEMA, data), [], "run check_format.py --write")
        self.assertIn("is missing", c.schema_errors(c.SCHEMA.with_name("no-such-schema.json"), data)[0])
        self.assertIn("differs", c.schema_errors(c.DATA, data)[0])


STEPS = """\
### B.2. Steps of the State Model

| Model step | Rows of Appendix C | Note |
| --- | --- | --- |
| `take_hello` | Member: `hello` | |
| `recv` | Member: `data` | |
| `restart` | Idle, Member: `start` | |
| `adv_send` | none | the adversary's |
"""
RULES = {
    "states": {"idle": {"name": "Idle"}, "member": {"name": "Member"}},
    "outcomes": [
        {"states": ["idle"], "inputs": ["hello", "data"]},
        {"states": ["member"], "inputs": ["hello"]},
        {"states": ["member"], "inputs": ["data"]},
        {"states": ["idle", "member"], "inputs": ["start"]},
    ],
}
BUS = "".join(f"transition {step}(d: dev)\n" for step in ("take_hello", "recv", "restart", "adv_send"))


class ModelSteps(unittest.TestCase):
    def errors(self, text: str, bus: str = BUS) -> list[str]:
        problems: list[str] = []
        c.check_model_steps(text, c.outcome_pairs(RULES), bus, problems)
        return problems

    def test_accepts(self):
        self.assertEqual(self.errors(STEPS), [])

    def test_step_named_by_no_row(self):
        errors = self.errors(STEPS, bus=BUS + "transition forget(d: dev)\n")
        self.assertEqual(errors, ["Appendix B.2: the state model step forget has 0 rows, not one"])

    def test_step_not_in_model(self):
        errors = self.errors(STEPS.replace("| `recv` |", "| `receive` |"))
        self.assertTrue(any("does not name one transition" in e for e in errors))

    def test_step_twice(self):
        errors = self.errors(STEPS.replace("| `adv_send` | none |", "| `recv` | none |"))
        self.assertTrue(any("step recv has 2 rows" in e for e in errors))

    def test_step_names_a_pair_without_an_outcome(self):
        errors = self.errors(STEPS.replace("Member: `hello`", "Member: `inner`"))
        self.assertEqual(errors, ["Appendix B.2: row `take_hello`: the rules have no outcome for Member and inner"])

    def test_step_without_a_pair_needs_a_note(self):
        errors = self.errors(STEPS.replace("| none | the adversary's |", "| none | |"))
        self.assertTrue(any("has no note" in e for e in errors))


if __name__ == "__main__":
    unittest.main()

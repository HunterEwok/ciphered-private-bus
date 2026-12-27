# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for format_rules.py: the rules of the format pass, and each check catches a change.

Run: python3 -m unittest discover -s .github/scripts
"""

import copy
import sys
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_format as c
import format_data
import format_rules as f


@unittest.skipUnless(c.RULES.exists(), "docs/spec/format-rules.toml is not present")
class RulesOfTheFormat(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        api = tomllib.loads(c.API.read_text(encoding="utf-8"))
        cls.right = f.read(c.RULES, format_data.read(c.DATA).raw, api)
        cls.document = c.DOC.read_text(encoding="utf-8")

    def setUp(self):
        self.rules = copy.deepcopy(self.right)
        self.raw = self.rules.raw

    def statement(self, identifier: str) -> f.Table:
        return next(s.entry for s in f.statements(self.raw) if s.entry.get("id") == identifier)

    def outcome(self, identifier: str) -> f.Table:
        return next(outcome for outcome in self.raw["outcomes"] if outcome["id"] == identifier)

    def expect(self, *phrases: str) -> None:
        found = f.errors(self.rules)
        for phrase in phrases:
            self.assertTrue(any(phrase in e for e in found), f"{phrase!r} is not in {found}")

    def expect_difference(self, phrase: str, document: str | None = None) -> None:
        found = f.compare(self.rules, document or self.document)
        self.assertTrue(any(phrase in e for e in found), f"{phrase!r} is not in {found}")


class Data(RulesOfTheFormat):
    def test_the_rules_pass(self):
        self.assertEqual(f.errors(self.rules), [])

    def test_unknown_and_missing_keys(self):
        self.outcome("T-001")["note"] = "x"
        del self.raw["states"]["stopped"]["holds"]
        self.expect("outcome T-001: `note` is not a key", "states.stopped: no `holds`")

    def test_unknown_key_of_a_statement(self):
        self.statement("R-001")["reason"] = "x"
        self.expect("`reason` is not a key")

    def test_names_that_are_not_defined(self):
        case = self.outcome("T-001")["cases"][0]
        case.update(first=["no_action"], sends=["no_message"], events=["CPB_EVENT_NONE"], check="CPB_CHECK_UNLISTED")
        case["next"] = ["no_state"]
        self.outcome("T-001")["see"].append("no_topic")
        self.expect(
            "the action no_action",
            "the message no_message",
            "the event CPB_EVENT_NONE",
            "the check CPB_CHECK_UNLISTED",
            "the state no_state",
            "the topic no_topic",
        )

    def test_check_of_a_statement_that_the_interface_does_not_list(self):
        self.statement("R-001")["check"] = "CPB_CHECK_UNLISTED"
        self.expect("the check CPB_CHECK_UNLISTED is not defined")

    def test_action_that_no_outcome_uses(self):
        self.raw["actions"]["spare"] = {"does": ["Waits."], "see": []}
        self.expect("spare is a shared action or reaction that no outcome uses")

    def test_message_that_is_no_input(self):
        del self.raw["inputs"]["group_closure"]
        for outcome in self.raw["outcomes"]:
            outcome["inputs"] = [name for name in outcome["inputs"] if name != "group_closure"]
        self.expect("the message group_closure of format.toml is no input")

    def test_command_that_the_interface_does_not_have(self):
        self.rules.commands.remove("cpb_core_create_group")
        self.expect("inputs.cpb_core_create_group: api.toml has no such function")

    def test_identifier_that_stands_twice(self):
        self.statement("R-002")["id"] = "R-001"
        self.expect("the identifier R-001 stands 2 times")

    def test_form_and_prefix_of_an_identifier(self):
        self.statement("R-001")["id"] = "R-1"
        self.statement("F-002")["id"] = "R-999"
        self.expect("R-1 is not the form of an identifier", "R-999 is a statement with the prefix F")

    def test_key_word_without_identifier_or_with_another_level(self):
        del self.statement("F-001")["id"]
        self.statement("F-002")["level"] = "MAY"
        self.expect("holds a key word and has no `id`", "`level` is not a key word that the statement holds")

    def test_level_of_a_statement_without_key_word(self):
        self.statement("R-001")["level"] = "MUST"
        self.expect("`level` is MUST, which the statement does not hold")

    def test_colon_without_a_list(self):
        self.statement("R-001")["says"] = "A device discards:"
        self.expect("a colon at the end goes with the list")

    def test_text_that_is_no_sentence_or_names_a_section_by_number(self):
        self.outcome("T-001")["cases"][0]["does"] = ["discards it", "Discards it (Section 3.5)."]
        self.expect("not a sentence: discards it", "names a section by its number")

    def test_topic_named_in_a_text_that_does_not_exist(self):
        self.outcome("T-001")["cases"][0]["does"] = ["Checks it as `no_topic` says."]
        self.expect("names `no_topic`, which is no topic")

    def test_pair_without_an_outcome_and_pair_with_two(self):
        self.outcome("T-001")["inputs"].remove("group_closure")
        self.expect("the state new_device and the input group_closure are in 0 outcomes")
        self.outcome("T-001")["inputs"] += ["group_closure", "group_closure"]
        self.expect("the state new_device and the input group_closure are in 2 outcomes")

    def test_case_that_no_input_reaches(self):
        cases = self.outcome("T-001")["cases"]
        cases.append(dict(cases[-1]))
        self.expect("a case without `when` stands before another one")

    def test_two_next_states_need_their_reason(self):
        case = self.outcome("T-001")["cases"][0]
        case.pop("why", None)
        case["next"] = ["stopped", "the same"]
        self.expect("a case with two next states")


class Document(RulesOfTheFormat):
    def test_the_document_says_the_same(self):
        self.assertEqual(f.compare(self.rules, self.document), [])

    def test_requirement_in_other_words(self):
        self.statement("R-001")["says"] = "A device takes every message."
        self.expect_difference("R-001: format.md, Section 3.2, does not say")
        self.expect_difference("format.md 3.2: 0 requirements of the data say")

    def test_section_references_and_topic_names_are_the_same_words(self):
        topics = {"host_line", "bootstrapping_code"}
        said = "Checks it as `host_line` says (`bootstrapping_code`)."
        self.assertEqual(
            f.plain(said, topics), f.plain("**Checks.** checks it as Section 7.4 says (Section 8.1);", topics)
        )
        self.assertNotEqual(f.plain(said, topics), f.plain("Checks it as `other` says.", topics))

    def test_states_and_inputs(self):
        self.raw["states"]["stopped"]["name"] = "Halted"
        self.expect_difference("do not list the same states")
        self.raw["inputs"]["startup"]["kind"] = "message"
        self.expect_difference("the input startup is a message in the data")

    def test_row_of_other_states(self):
        self.outcome("T-001")["states"].append("stopped")
        self.expect_difference("T-001: format.md C.3 has no row with these states and inputs")

    def test_event_next_state_and_section(self):
        case = self.outcome("T-001")["cases"][0]
        case.update(events=["CPB_EVENT_EPOCH_CHANGED"], next=["stopped"])
        self.outcome("T-001")["see"] = ["host_line"]
        self.expect_difference("names CPB_EVENT_EPOCH_CHANGED")
        self.expect_difference("T-001: the next states are {'Stopped'}")
        self.expect_difference("T-001: only one of format.md C.3 and the data cites Section")


if __name__ == "__main__":
    unittest.main()

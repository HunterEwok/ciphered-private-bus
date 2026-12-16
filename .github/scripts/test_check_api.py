# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests for check_api.py: for every check, a description it accepts and one it rejects.

Run: python3 -m unittest discover -s .github/scripts
"""

import sys
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_api as c

MINI = """\
[[group]]
name = "core"
title = "Core"
description = "The core."

[[constant]]
name = "CPB_SALT_LENGTH"
group = "core"
value = 32
format_number = "Nsalt"
description = "A salt."

[[constant]]
name = "CPB_MAX_HASH_LENGTH"
group = "core"
value = 64
suite_length_ceiling = "Nh"
description = "A hash."

[[enum]]
name = "cpb_packet_kind"
group = "core"
format_enum = "PacketKind"
traced = true
description = "Packet kinds."
values = [
  { name = "CPB_PACKET_KIND_SETUP", value = 1, format_value = "setup", description = "Setup." },
]

[[opaque]]
name = "cpb_core"
group = "core"
description = "A core."

[[struct]]
name = "cpb_key_reference"
group = "core"
description = "A key reference."
fields = [
  { name = "bytes", type = "uint8_t", length = "CPB_MAX_HASH_LENGTH", description = "The hash." },
]

[[struct]]
name = "cpb_peer"
group = "core"
description = "A peer."
fields = [
  { name = "device", type = "cpb_key_reference", description = "The device." },
]

[[function]]
name = "cpb_core_get_peer"
group = "core"
returns = "cpb_status"
description = "Gets a peer."
parameters = [
  { name = "core", type = "const cpb_core *", description = "The core." },
  { name = "peer", type = "cpb_peer *", description = "Receives the peer." },
]
"""

SCHEMA = {
    "specification_version": "1.0.0",
    "named_numbers": {"Nsalt": 32},
    "cipher_suites": {"0x0001": {"Nh": 32}, "0x0002": {"Nh": 48}},
    "types": [{"name": "PacketKind", "kind": "enum", "values": [{"name": "setup", "value": 1}]}],
}


def interface_of(text: str) -> tuple[c.Interface, list[str]]:
    errors: list[str] = []
    raw = tomllib.loads(text)
    # cpb_status is the return type of the functions; a one-value enumeration stands for it.
    raw.setdefault("enum", []).insert(
        0,
        {
            "name": "cpb_status",
            "group": "core",
            "class_enum": "cpb_error_class",
            "description": "Status.",
            "values": [
                {"name": "CPB_STATUS_OK", "class": "CPB_ERROR_CLASS_NONE", "value": 0, "description": "Done."},
            ],
        },
    )
    raw["enum"].insert(
        1,
        {
            "name": "cpb_error_class",
            "group": "core",
            "description": "Class.",
            "values": [{"name": "CPB_ERROR_CLASS_NONE", "value": 0, "description": "None."}],
        },
    )
    return c.load_interface(raw, errors, text), errors


def all_errors(text: str) -> list[str]:
    interface, errors = interface_of(text)
    c.check_names(interface, errors)
    c.check_types(interface, errors)
    c.check_constants(interface, SCHEMA, errors)
    c.check_enums(interface, SCHEMA, errors)
    c.check_classes(interface, errors)
    return errors


class DescriptionTest(unittest.TestCase):
    def test_accepts_the_mini_description(self) -> None:
        self.assertEqual(all_errors(MINI), [])

    def assert_rejects(self, text: str, fragment: str) -> None:
        errors = all_errors(text)
        self.assertTrue(any(fragment in error for error in errors), errors)

    def test_rejects_a_name_without_prefix(self) -> None:
        self.assert_rejects(MINI.replace('"cpb_core_get_peer"', '"core_get_peer"'), "does not begin with cpb_")

    def test_rejects_a_long_name(self) -> None:
        long_name = "cpb_" + "x" * c.MAX_NAME_LENGTH
        self.assert_rejects(MINI.replace('"cpb_core_get_peer"', f'"{long_name}"'), "longer than")

    def test_rejects_a_constant_in_lower_case(self) -> None:
        self.assert_rejects(MINI.replace('"CPB_SALT_LENGTH"', '"CPB_salt_LENGTH"'), "not written in the case")

    def test_rejects_a_missing_description(self) -> None:
        self.assert_rejects(MINI.replace('description = "Gets a peer."', 'description = ""'), "has no description")

    def test_rejects_an_unknown_group(self) -> None:
        text = MINI.replace('name = "cpb_core"\ngroup = "core"', 'name = "cpb_core"\ngroup = "nowhere"')
        self.assert_rejects(text, "names no group")

    def test_rejects_a_thread_safe_that_is_not_boolean(self) -> None:
        text = MINI.replace('returns = "cpb_status"', 'returns = "cpb_status"\nthread_safe = "yes"')
        self.assert_rejects(text, "thread_safe")

    def test_rejects_a_name_defined_twice(self) -> None:
        self.assert_rejects(MINI.replace('"cpb_peer"', '"cpb_key_reference"'), "defined twice")

    def test_rejects_a_type_used_before_its_definition(self) -> None:
        key_reference = MINI[
            MINI.index('[[struct]]\nname = "cpb_key_reference"') : MINI.index('[[struct]]\nname = "cpb_peer"')
        ]
        text = MINI.replace(key_reference, "").replace("[[function]]", key_reference + "[[function]]")
        self.assert_rejects(text, "cpb_peer.device has a type not defined before it")

    def test_rejects_an_array_length_that_is_a_bare_number(self) -> None:
        self.assert_rejects(MINI.replace('length = "CPB_MAX_HASH_LENGTH"', 'length = "32"'), "not a named constant")

    def test_rejects_an_unknown_return_type(self) -> None:
        self.assert_rejects(MINI.replace('returns = "cpb_status"', 'returns = "cpb_result"'), "unknown type")

    def test_rejects_a_constant_that_differs_from_the_format(self) -> None:
        self.assert_rejects(
            MINI.replace("value = 32\nformat_number", "value = 16\nformat_number"), "the format says 32"
        )

    def test_rejects_a_format_number_the_format_does_not_have(self) -> None:
        self.assert_rejects(MINI.replace('format_number = "Nsalt"', 'format_number = "Nother"'), "does not have")

    def test_rejects_a_suite_length_above_its_ceiling(self) -> None:
        self.assert_rejects(
            MINI.replace("value = 64\nsuite_length_ceiling", "value = 32\nsuite_length_ceiling"), "above the ceiling"
        )

    def test_accepts_a_suite_length_below_its_ceiling(self) -> None:
        self.assertEqual(
            all_errors(MINI.replace("value = 64\nsuite_length_ceiling", "value = 48\nsuite_length_ceiling")), []
        )

    def test_rejects_a_status_without_class(self) -> None:
        interface, errors = interface_of(MINI)
        del interface.raw["enum"][0]["values"][0]["class"]
        c.check_classes(interface, errors)
        self.assertIn("api.toml: CPB_STATUS_OK has no class of cpb_error_class", errors)

    def test_rejects_an_enumeration_that_differs_from_the_format(self) -> None:
        self.assert_rejects(MINI.replace('format_value = "setup"', 'format_value = "data"'), "does not list the values")

    def test_rejects_two_names_with_one_value(self) -> None:
        text = MINI.replace(
            'description = "Setup." },',
            'description = "Setup." },\n  { name = "CPB_PACKET_KIND_DATA", value = 1, description = "Data." },',
        )
        self.assert_rejects(text, "gives one value to two names")


class TraceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.interface, _errors = interface_of(MINI)

    def test_compare_lists_finds_missing_extra_and_twice(self) -> None:
        errors: list[str] = []
        c.compare_lists("step", ["a", "b"], ["b", "c", "c"], errors)
        self.assertIn("api-trace.toml: step a has no row", errors)
        self.assertIn("api-trace.toml: step c is not in its source", errors)
        self.assertIn("api-trace.toml: step c has two rows", errors)

    def test_compare_lists_accepts_equal_lists(self) -> None:
        errors: list[str] = []
        c.compare_lists("step", ["a", "b"], ["b", "a"], errors)
        self.assertEqual(errors, [])

    def test_elements_exist_and_every_function_has_a_row(self) -> None:
        errors: list[str] = []
        trace = {"goal": [{"elements": ["cpb_core_get_peer", "cpb_core_missing"]}]}
        c.check_elements(self.interface, trace, errors)
        self.assertTrue(any("cpb_core_missing, which api.toml does not define" in error for error in errors))
        self.assertIn("api-trace.toml: no row names CPB_PACKET_KIND_SETUP", errors)

    def test_elements_accepts_fields_and_complete_rows(self) -> None:
        errors: list[str] = []
        trace = {"goal": [{"elements": ["cpb_core_get_peer", "CPB_PACKET_KIND_SETUP", "cpb_peer.device"]}]}
        c.check_elements(self.interface, trace, errors)
        self.assertEqual(errors, [])

    def test_a_row_without_element_needs_a_reason(self) -> None:
        errors: list[str] = []
        trace = {"bus_step_outside": [{"step": "adv"}], "goal": [{"elements": ["cpb_core_get_peer"]}]}
        c.check_elements(self.interface, trace, errors)
        self.assertTrue(any("names no element and says no reason" in error for error in errors))
        errors = []
        trace["bus_step_outside"] = [{"step": "adv", "reason": "the attacker"}]
        trace["goal"][0]["elements"].append("CPB_PACKET_KIND_SETUP")
        c.check_elements(self.interface, trace, errors)
        self.assertEqual(errors, [])

    def test_goal_sentences_about_the_application_need_a_row(self) -> None:
        goals = "# Goals\n\n## 1. One\n\nThe bus moves packets. It reports each packet to the application.\n"
        sources = c.Sources([], [], [], [], [], [], goals, "", "")
        errors: list[str] = []
        c.check_goal_rows({}, sources, errors)
        self.assertEqual(
            errors, ["api-trace.toml: no [[goal]] row covers the sentence: It reports each packet to the application."]
        )
        errors = []
        trace = {"goal": [{"section": "1. One", "phrase": "reports each packet"}]}
        c.check_goal_rows(trace, sources, errors)
        self.assertEqual(errors, [])

    def test_goal_phrase_and_section_must_exist(self) -> None:
        goals = "## 1. One\n\nThe bus moves packets.\n"
        sources = c.Sources([], [], [], [], [], [], goals, "", "")
        errors: list[str] = []
        c.check_goal_rows({"goal": [{"section": "2. Two", "phrase": "moves files"}]}, sources, errors)
        self.assertIn("api-trace.toml: goals.md does not say: moves files", errors)
        self.assertIn("api-trace.toml: goals.md has no section 2. Two", errors)

    def test_the_application_protocol_is_not_the_application(self) -> None:
        self.assertIsNone(c.INTERFACE_SENTENCE.search("The setup packet states the application protocol number."))
        self.assertIsNotNone(c.INTERFACE_SENTENCE.search("The application may shorten it."))

    def test_format_rule_phrase_and_section_must_exist(self) -> None:
        format_text = "## 12. Transport\n\nThe transport delivers a message whole.\n"
        sources = c.Sources([], [], [], [], [], [], "", format_text, "")
        errors: list[str] = []
        c.check_format_rows({"format_rule": [{"section": "12", "phrase": "delivers a message whole"}]}, sources, errors)
        self.assertEqual(errors, [])
        c.check_format_rows({"format_rule": [{"section": "13", "phrase": "loses it"}]}, sources, errors)
        self.assertEqual(len(errors), 2)

    def test_models_are_read_by_their_keywords(self) -> None:
        self.assertEqual(c.model_bus_steps("transition send(a: t)\n  x\ntransition recv(b: t)\n"), ["send", "recv"])
        self.assertEqual(c.model_keys_rules("rule A:\nrule B:\n#ifdef X\nrule A:\n#endif\n"), ["A", "B"])


class FilesTest(unittest.TestCase):
    def test_reference_block_is_replaced_between_its_markers(self) -> None:
        guide = f"before\n{c.REFERENCE_BEGIN}\nold\n{c.REFERENCE_END}\nafter\n"
        self.assertEqual(c.with_reference(guide, "new"), "before\nnew\nafter\n")
        with self.assertRaises(ValueError):
            c.with_reference("no block", "new")

    def test_header_has_license_guard_and_thread_text(self) -> None:
        interface, _errors = interface_of(MINI)
        interface.raw["api"] = {"name": "Test", "specification_version": "1.0.0"}
        header = c.build_header(interface)
        self.assertTrue(header.startswith("/* SPDX-License-Identifier: MPL-2.0 */"))
        self.assertIn("#ifndef CPB_H", header)
        self.assertIn(c.ONE_THREAD_TEXT.split(":")[0], header)
        self.assertIn("CPB_PACKET_KIND_MAX_ENUM = CPB_ENUM_MAX_VALUE", header)
        self.assertLess(header.index("} cpb_key_reference;"), header.index("} cpb_peer;"))
        self.assertTrue(all(len(line) <= c.LINE_WIDTH for line in header.splitlines()))

    def test_the_repository_files_are_the_files_built(self) -> None:
        self.assertEqual(c.run(write=False), [])


if __name__ == "__main__":
    unittest.main()

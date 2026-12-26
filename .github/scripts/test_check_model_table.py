# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of check_model_table.py."""

from __future__ import annotations

import unittest
from dataclasses import replace

import check_model_table as checker

TRACES = """# SPDX-License-Identifier: MPL-2.0

# ---------- runs ----------

# a device takes a group state
#   guard: take_state__g1
sat trace {
  owner_decide
  bind
  take_state
  assert exists D. known(D) != zero
}
# a device restarts
unsat trace {
  restart
}
"""

KEYS_MODEL = """/*
 * Variants with one defect each, selected with -D: each must falsify the lemma named.
 *   WITHOUT_SIGNATURE breaks group_state_is_approved
 *     when a group state is taken without its signature
 *   WITHOUT_ENCRYPTION breaks payload_is_hidden
 *     when the body of a packet is sent beside the packet
 *   WITHOUT_ENCRYPTION breaks display_names_are_hidden
 *     when the body of a packet is sent beside the packet
 *
 * Variants that drop one of two lines; each must keep the lemma named:
 *   WITHOUT_GROUP_IN_ANNOUNCEMENT keeps payload_is_hidden
 *     when the announcements do not name the group
 */

// property (goal 7): nobody reads the payload.
//   "can read its payload"
lemma payload_is_hidden:

// run (goal 2): a device enters the group.
//   "A new device goes through bootstrapping"
lemma new_device_enters_the_group: exists-trace

// exception (Residual risk): the attacker holds the owner key.
//   "A stolen owner key"
lemma stolen_owner_key_approves: exists-trace
"""

RESTRICTIONS = """
restriction Once:
  "All x #i #j. Took(x) @ i & Took(x) @ j ==> #i = #j"
"""

TEST = "tests/conformance/tests/runs.rs::a_run"


def context() -> checker.Context:
    traces = checker.read_traces(TRACES)
    return checker.Context(
        safeties=["only_owner", "no_rollback"],
        traces={
            checker.REACHABLE: traces[:1],
            checker.IMPOSSIBLE: [checker.Trace(1, trace.says, trace.steps) for trace in traces[1:]],
        },
        keys_runs=checker.read_runs(KEYS_MODEL),
        variants=checker.read_variants(KEYS_MODEL),
        restrictions=set(checker.RESTRICTION.findall(RESTRICTIONS)),
        oracle_text='property: "only_owner"',
        tests={TEST},
    )


def table() -> dict:
    return {
        "property": [{"name": "only_owner", "oracle": True}, {"name": "no_rollback", "tests": [TEST]}],
        "run": [
            {"file": checker.REACHABLE, "number": 1, "says": "a device takes a group state", "tests": [TEST]},
            {
                "file": checker.IMPOSSIBLE,
                "number": 1,
                "says": "a device restarts",
                "tests": [TEST],
                "refused_by": "it does not",
            },
        ],
        "keys_run": [{"lemma": "new_device_enters_the_group", "outside": "not shown"}],
        "keys_variant": [
            {
                "name": "WITHOUT_SIGNATURE",
                "falsifies": "group_state_is_approved",
                "says": "a group state is taken without its signature",
                "awaits": "a sender",
            },
            {
                "name": "WITHOUT_ENCRYPTION",
                "falsifies": "payload_is_hidden",
                "says": "the body of a packet is sent beside the packet",
                "awaits": "a sender",
            },
            {
                "name": "WITHOUT_ENCRYPTION",
                "falsifies": "display_names_are_hidden",
                "says": "the body of a packet is sent beside the packet",
                "awaits": "a sender",
            },
        ],
    }


class ReadTest(unittest.TestCase):
    def test_traces_keep_their_comment_without_the_notes(self) -> None:
        traces = checker.read_traces(TRACES)
        self.assertEqual([trace.says for trace in traces], ["a device takes a group state", "a device restarts"])
        self.assertEqual(traces[0].steps, ("owner_decide", "bind", "take_state"))

    def test_variants_are_those_of_one_defect(self) -> None:
        names = [name for name, _, _ in checker.read_variants(KEYS_MODEL)]
        self.assertEqual(names, ["WITHOUT_SIGNATURE", "WITHOUT_ENCRYPTION", "WITHOUT_ENCRYPTION"])

    def test_a_run_is_a_lemma_the_model_calls_so(self) -> None:
        self.assertEqual(checker.read_runs(KEYS_MODEL), ["new_device_enters_the_group"])


class CheckTest(unittest.TestCase):
    def test_a_whole_table_passes(self) -> None:
        result = checker.check_table(table(), context())
        self.assertEqual(result.errors, [])
        self.assertEqual(len(result.awaiting), 3)

    def test_a_property_without_a_row_fails(self) -> None:
        rows = table()
        rows["property"].pop()
        self.assertIn("property no_rollback: no row", checker.check_table(rows, context()).errors)

    def test_two_statuses_fail(self) -> None:
        rows = table()
        rows["property"][1]["outside"] = "also"
        errors = checker.check_table(rows, context()).errors
        self.assertTrue(any("needs exactly one" in error for error in errors))

    def test_an_oracle_the_oracle_does_not_name_fails(self) -> None:
        rows = table()
        rows["property"][1] = {"name": "no_rollback", "oracle": True}
        errors = checker.check_table(rows, context()).errors
        self.assertTrue(any("does not name no_rollback" in error for error in errors))

    def test_a_property_the_oracle_names_only_in_a_comment_fails(self) -> None:
        source = '/// Breaks `no_rollback` as well.\n    // property: "no_rollback"\n'
        self.assertFalse(replace(context(), oracle_text=source).oracle_names("no_rollback"))
        self.assertTrue(replace(context(), oracle_text='    property: "no_rollback",').oracle_names("no_rollback"))

    def test_a_missing_test_fails(self) -> None:
        rows = table()
        rows["run"][0]["tests"] = ["tests/conformance/tests/runs.rs::another_run"]
        errors = checker.check_table(rows, context()).errors
        self.assertTrue(any("no test" in error for error in errors))

    def test_an_impossible_run_with_tests_says_how_it_is_refused(self) -> None:
        rows = table()
        del rows["run"][1]["refused_by"]
        errors = checker.check_table(rows, context()).errors
        self.assertTrue(any("refused_by" in error for error in errors))

    def test_a_reachable_run_may_say_where_the_format_narrows_it(self) -> None:
        rows = table()
        rows["run"][0]["narrowed_by"] = "the format takes only the later session"
        self.assertEqual(checker.check_table(rows, context()).errors, [])

    def test_only_a_reachable_run_with_tests_says_where_it_is_narrowed(self) -> None:
        rows = table()
        rows["run"][1]["narrowed_by"] = "the format takes only the later session"
        errors = checker.check_table(rows, context()).errors
        self.assertTrue(any("only a reachable run with tests" in error for error in errors))

    def test_an_empty_narrowing_fails(self) -> None:
        rows = table()
        rows["run"][0]["narrowed_by"] = " "
        errors = checker.check_table(rows, context()).errors
        self.assertTrue(any("in words" in error for error in errors))

    def test_a_changed_trace_leaves_its_row_behind(self) -> None:
        rows = table()
        rows["run"][0]["says"] = "something else"
        errors = checker.check_table(rows, context()).errors
        self.assertTrue(any("not the comment of the trace" in error for error in errors))

    def test_a_variant_the_header_does_not_list_fails(self) -> None:
        rows = table()
        rows["keys_variant"][0]["name"] = "WITHOUT_ROOT"
        errors = checker.check_table(rows, context()).errors
        self.assertTrue(any("the model has none such" in error for error in errors))

    def test_a_restriction_has_a_row_only_where_the_tests_check_it(self) -> None:
        rows = table()
        rows["keys_restriction"] = [{"name": "Once", "tests": [TEST]}]
        self.assertEqual(checker.check_table(rows, context()).errors, [])
        rows["keys_restriction"].append({"name": "Twice", "tests": [TEST]})
        errors = checker.check_table(rows, context()).errors
        self.assertEqual(errors, ["keys_restriction Twice: the model has none such"])


class NamedTest(unittest.TestCase):
    """What counts as an element of the interface named by the tests."""

    def test_a_function_is_named_by_the_method_that_calls_it(self) -> None:
        self.assertTrue(checker.named_in_tests("cpb_core_cancel_transfer", "world.cancel_transfer(device)"))

    def test_a_member_is_named_where_it_is_read(self) -> None:
        self.assertTrue(checker.named_in_tests("cpb_core_limits.receive_window", "limits.receive_window = 4"))

    def test_a_member_is_named_where_a_pattern_takes_it_out(self) -> None:
        self.assertTrue(checker.named_in_tests("cpb_core_limits.receive_window", "let Limits { receive_window, .. } ="))

    def test_a_member_of_another_name_is_not(self) -> None:
        self.assertFalse(checker.named_in_tests("cpb_core_limits.receive_window", "limits.max_peers = 4"))

    def test_the_simulator_names_only_the_loop_of_the_application(self) -> None:
        loop = "cpb_core_poll_transmit(core) cpb_core_revoke_bootstrapping_code(core)"
        self.assertTrue(checker.named("cpb_core_poll_transmit", "", loop))
        self.assertFalse(checker.named("cpb_core_revoke_bootstrapping_code", "", loop))

    def test_an_element_no_run_can_reach_counts_with_its_reason(self) -> None:
        self.assertTrue(checker.named("CPB_STATUS_NUMBER_EXHAUSTED", "", ""))
        self.assertTrue(checker.OUTSIDE_TESTS["CPB_STATUS_NUMBER_EXHAUSTED"])


if __name__ == "__main__":
    unittest.main()

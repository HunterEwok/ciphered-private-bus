# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""Tests of check_goals_trace.py on a small set of goals and models."""

from __future__ import annotations

import copy
import unittest

import check_goals_trace as g

GOALS = """# Goals

## Scope

The bus connects devices. The bus trusts no network.

### 1. Integrity

- A member accepts a packet at most once.
- The host certifies the state.
"""

BUS = """safety [at_most_once] !dup
invariant [aux_dup] !dup
safety [aux_other] !dup
"""

KEYS = """/*
 *   WITHOUT_ORIGIN breaks packet_is_authentic
 *     when a packet names no sender
 *   WITHOUT_ORIGIN breaks key_is_secret
 *     when a packet names no sender
 *   WITHOUT_ONE_OF_TWO keeps packet_is_authentic
 *     when one of two names is left out
 */

// property (Scope): a packet comes from its sender.
//   "trusts no network"
lemma packet_is_authentic:
lemma packet_is_authentic [heuristic={p}]:

// helper of packet_is_authentic: nobody learns the key.
lemma key_is_secret:

// run (goal 1): a packet is taken.
//   "accepts a packet at most once"
lemma member_takes_a_packet: exists-trace

// exception (goal 1): a packet is lost.
//   "at most once"
lemma packet_is_lost: exists-trace
"""

TRACES = """# a member sends a packet; the host
#   accepts it
sat trace {
  send
}
# a member sends a packet twice
sat trace {
  send
}
"""

README = "The check prints them. 1 of the 4 sentences of the goals are\nopen; it says so."

TRACE = {
    "sentence": [
        {"section": "Scope", "phrase": "The bus connects devices.", "status": "text"},
        {"section": "Scope", "phrase": "trusts no network", "status": "proven", "properties": ["packet_is_authentic"]},
        {
            "section": "1. Integrity",
            "phrase": "at most once",
            "status": "proven",
            "properties": ["at_most_once"],
            "runs": ["member_takes_a_packet", "packet_is_lost", "the host accepts it"],
            "event": True,
        },
        {"section": "1. Integrity", "phrase": "The host certifies", "status": "open", "note": "not yet"},
    ]
}


def run(trace=None, goals=GOALS, bus=BUS, keys=KEYS, traces=TRACES, readme=README):
    return g.check(goals, TRACE if trace is None else trace, bus, keys, traces, readme)


def changed(index, **fields):
    trace = copy.deepcopy(TRACE)
    trace["sentence"][index].update(fields)
    return trace


class GoalsTraceTest(unittest.TestCase):
    def test_complete_table_passes_and_prints_open_rows(self):
        errors, open_rows = run()
        self.assertEqual(errors, [])
        self.assertEqual(open_rows, ["open: 1. Integrity: The host certifies (not yet)"])

    def test_sections_split_as_the_whole(self):
        self.assertEqual([name for name, _found in g.sections(GOALS)], ["Scope", "1. Integrity"])

    def test_sentence_without_row(self):
        trace = copy.deepcopy(TRACE)
        del trace["sentence"][0]
        errors, _ = run(trace)
        self.assertIn("goals-trace.toml: no row for the sentence of 'Scope': The bus connects devices.", errors)

    def test_stale_phrase(self):
        errors, _ = run(changed(1, phrase="trusts no transport"))
        self.assertTrue(any("no sentence of 'Scope' says: trusts no transport" in e for e in errors))

    def test_phrase_in_two_sentences(self):
        errors, _ = run(changed(0, phrase="The bus"))
        self.assertTrue(any("sentences of 'Scope' say: The bus" in e for e in errors))

    def test_second_row_for_one_sentence(self):
        trace = copy.deepcopy(TRACE)
        trace["sentence"].append({"section": "Scope", "phrase": "connects", "status": "text"})
        errors, _ = run(trace)
        self.assertTrue(any("has a second row" in e for e in errors))

    def test_unknown_section(self):
        errors, _ = run(changed(0, section="Purpose"))
        self.assertTrue(any("no section with sentences named 'Purpose'" in e for e in errors))

    def test_proven_without_property(self):
        errors, _ = run(changed(2, properties=[]))
        self.assertTrue(any("a proven sentence names no property" in e for e in errors))

    def test_unknown_status(self):
        errors, _ = run(changed(0, status="done"))
        self.assertTrue(any("the status 'done' is none of" in e for e in errors))

    def test_wider_and_outside_need_a_note(self):
        for status in ("wider", "outside"):
            errors, _ = run(changed(0, status=status))
            self.assertTrue(any(f"a {status} sentence says in no note" in e for e in errors), status)

    def test_unknown_property(self):
        errors, _ = run(changed(2, properties=["at_most_twice", "at_most_once"]))
        self.assertTrue(any("at_most_twice is no safety of bus.pyv and no lemma of keys.spthy" in e for e in errors))

    def test_property_named_by_no_row(self):
        errors, _ = run(bus=BUS + "safety [thresholds_kept] !below\n")
        self.assertIn("goals-trace.toml: the property thresholds_kept is named by no row", errors)

    def test_invariants_and_runs_need_no_row(self):
        errors, _ = run()
        self.assertFalse(any("aux_" in e or "key_is_secret" in e or "packet_is_lost" in e for e in errors))

    def test_the_sentence_a_lemma_quotes_names_the_lemma(self):
        errors, _ = run(changed(2, runs=["packet_is_lost", "the host accepts it"]))
        said = "runs of this sentence does not name member_takes_a_packet: A member accepts a packet at most once."
        self.assertIn(f"goals-trace.toml: {said}", errors)

    def test_a_lemma_without_words_of_the_goals(self):
        errors, _ = run(keys=KEYS.replace('"at most once"', '"at most twice"'))
        self.assertIn("keys.spthy: the lemma packet_is_lost: goal 1 of the goals does not say: at most twice", errors)

    def test_a_property_is_no_run(self):
        errors, _ = run(changed(2, runs=["packet_is_authentic"]))
        said = "the run packet_is_authentic is no exists-trace lemma of keys.spthy and names no sat trace"
        self.assertIn(f"goals-trace.toml row 3: {said}", errors)

    def test_name_in_both_models(self):
        errors, _ = run(keys=KEYS + "lemma at_most_once:\n")
        self.assertIn("at_most_once is both a safety of bus.pyv and a lemma of keys.spthy", errors)

    def test_readme_must_state_the_open_count(self):
        errors, _ = run(readme="2 of the 4 sentences of the goals are open")
        self.assertIn('models/README.md: it must say "1 of the 4 sentences of the goals are open"', errors)

    def test_unknown_field_and_kind(self):
        trace = changed(0, owner="x")
        trace["property"] = []
        errors, _ = run(trace)
        self.assertIn("goals-trace.toml row 1: unknown field owner", errors)
        self.assertIn("goals-trace.toml: unknown kind of row [[property]]", errors)

    def test_bus_runs_join_the_lines_of_a_comment(self):
        joined = ["a member sends a packet; the host accepts it", "a member sends a packet twice"]
        self.assertEqual(g.bus_runs(TRACES), joined)

    def test_unknown_keys_run(self):
        errors, _ = run(changed(2, runs=["member_walks"]))
        said = "the run member_walks is no exists-trace lemma of keys.spthy and names no sat trace"
        self.assertIn(f"goals-trace.toml row 3: {said}", errors)

    def test_bus_run_named_in_one_word(self):
        named = "# member_sends_alone\n#   a member sends a packet with nobody beside\nsat trace {\n  send\n}\n"
        runs = [*TRACE["sentence"][2]["runs"], "member_sends_alone"]
        errors, _ = run(changed(2, runs=runs), traces=TRACES + named)
        self.assertEqual(errors, [])
        errors, _ = run(changed(2, runs=runs), traces=TRACES + named + named)
        said = "2 sat traces of bus_traces.pyv.part have a comment that says: member_sends_alone"
        self.assertIn(f"goals-trace.toml row 3: {said}", errors)

    def test_bus_run_in_no_comment_or_in_two(self):
        for phrase, hits in (("the host drops it", 0), ("a member sends a packet", 2)):
            errors, _ = run(changed(2, runs=[phrase]))
            said = f"{hits} sat traces of bus_traces.pyv.part have a comment that says: {phrase}"
            self.assertIn(f"goals-trace.toml row 3: {said}", errors)

    def test_runs_must_be_a_list_of_names(self):
        for runs in ("member_takes_a_packet", [""], [1]):
            errors, _ = run(changed(2, runs=runs))
            self.assertIn("goals-trace.toml row 3: runs is not a list of names", errors, runs)

    def test_proven_event_without_run(self):
        errors, _ = run(changed(2, runs=[]))
        self.assertIn("goals-trace.toml row 3: a proven event names no run in which it happens", errors)

    def test_outside_event_without_run_passes(self):
        errors, _ = run(changed(2, status="outside", runs=[], note="no run shows it"))
        self.assertFalse(any("names no run" in e for e in errors))

    def test_event_is_true_or_false(self):
        errors, _ = run(changed(2, event="yes"))
        self.assertIn("goals-trace.toml row 3: event is not true or false", errors)

    def test_real_table_passes(self):
        self.assertEqual(g.main(), 0)


if __name__ == "__main__":
    unittest.main()

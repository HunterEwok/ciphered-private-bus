#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Shows that the proof of bus.ivy is not an empty one: checks that must fail do fail.

- start: the axioms hold together and the start exists, so the condition `false` fails there.
- steps: every step can happen in a state where all conditions of the invariant hold, so the
  assertion `false` at its end fails; so it does at the end of each branch of a step.
- order: `<=` of an ordered type is "less or equal", neither more nor less.
- breakages: for every property and every assertion of the model, with one rule of a step taken
  away the property fails. This shows that the induction rests on the rule, not that the attacker
  gets there from the start; what happens from the start is in bus_ivy_reachability.py.

Every control is a variant of bus.ivy made here by one named change. Prints one PASS or FAIL line
for each control with the address of what it is about, PASS meaning that it failed as it must, and
at the end ALL PASS or SOME FAILED.

Several variants are checked at a time, half as many as there are processors unless --jobs says
otherwise; the lines come in the order of the model all the same.

Run: python3 models/bus-ivy/bus_ivy_controls.py [--jobs N] [--model FILE] [--keep DIRECTORY]
It needs ivy_check of the package ms-ivy on the PATH.
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from bus_ivy_model import (
    EXPORTED_STEP,
    MODEL,
    START,
    ModelError,
    Report,
    addresses_of,
    default_jobs,
    part_of,
    properties_of,
    run_ivy,
    run_together,
    time_part,
    without_rule,
)


@dataclass(frozen=True)
class Breakage:
    """One rule taken away from a part of the model, and the property that fails without it."""

    condition: str
    left_out: str
    part: str  # the first words of the declaration that has the rule
    rule: str
    without: str
    step: str


BREAKAGES = (
    Breakage(
        condition="sends_only_as_permitted",
        left_out="the permission of the sender in the group state",
        part="action open_transfer(",
        rule="may_send(s, d, session_device(n)) & ",
        without="",
        step="open_transfer",
    ),
    Breakage(
        condition="takes_only_as_permitted",
        left_out="the permission of the sender in the group state",
        part="action take_setup(",
        rule="may_send(s, session_device(n), d) & ",
        without="",
        step="take_setup",
    ),
    Breakage(
        condition="host_opens_no_transfer_before_ready",
        left_out="the need for a certificate at the sender",
        part="action open_transfer(",
        rule=" & certified_to_open(d, s, session_device(n))",
        without="",
        step="open_transfer",
    ),
    Breakage(
        condition="only_members_exchange_packets",
        left_out="the permission that the line shows",
        part="action take_line(",
        rule="    require exchanges(d, s, session_device(n));\n",
        without="",
        step="take_line",
    ),
    Breakage(
        condition="held_state_is_approved_by_the_owner",
        left_out="the owner signature of the group state",
        part="action take_state_as_member(",
        rule=" & state_signed(s, k)",
        without="",
        step="take_state_as_member",
    ),
    Breakage(
        condition="held_owner_key_is_confirmed_by_the_owner",
        left_out="the confirmation of the owner key",
        part="action take_owner_key(",
        rule=" & confirmation_signed(g, k)",
        without="",
        step="take_owner_key",
    ),
    Breakage(
        condition="certificate_is_issued_by_the_host",
        left_out="the signature of the host",
        part="action take_certificate(",
        rule=" & certificate_signed(c)",
        without="",
        step="take_certificate",
    ),
    Breakage(
        condition="certificate_is_of_the_held_state",
        left_out="the group state that the certificate names",
        part="action take_certificate(",
        rule="certificate_state(c) = s & ",
        without="",
        step="take_certificate",
    ),
    Breakage(
        condition="no_group_rollback",
        left_out="the owner key updates that lead to the new group state",
        part="action take_state_as_member(",
        rule=" & updates_lead(g, state_group(s))",
        without="",
        step="take_state_as_member",
    ),
    Breakage(
        condition="no_state_rollback",
        left_out="the comparison with the group state it holds",
        part="definition later_than_held(",
        rule=" & later_state(S, T)",
        without="",
        step="take_state_as_member",
    ),
    Breakage(
        condition="no_certificate_rollback",
        left_out="the comparison of host numbers",
        part="action take_certificate(",
        rule="\n               & (certificate_number(C) < certificate_number(c) | C = c & ~ready(d))",
        without="",
        step="take_certificate",
    ),
    Breakage(
        condition="no_earlier_session_of_a_sender",
        left_out="the highest boot count it has taken of that device",
        part="action take_session(",
        rule="    require remembers_boot_count(d, session_device(n))\n"
        "            -> highest_boot_count(d, session_device(n)) <= session_boot_count(n);\n",
        without="",
        step="take_session",
    ),
    Breakage(
        condition="accepted_setup_is_made_by_the_sender",
        left_out="the setup packet itself",
        part="action take_setup(",
        rule="    require setup_packet(n, m, state_group(s), state_number(s), t, l);\n",
        without="",
        step="take_setup",
    ),
    Breakage(
        condition="taken_update_unavailable_is_made_by_the_sender",
        left_out="the update unavailable packet itself",
        part="action take_update_unavailable(",
        rule=" & update_unavailable_packet(k, q)",
        without="",
        step="take_update_unavailable",
    ),
    Breakage(
        condition="members_are_named_by_the_state",
        left_out="the line of the device in the group state",
        part="action take_state_as_member(",
        rule="state_names(s, d) & ",
        without="",
        step="take_state_as_member",
    ),
    Breakage(
        condition="host_is_named_as_host",
        left_out="the approval on this device",
        part="action take_approved_state(",
        rule="approved_state(d, s) & ",
        without="",
        step="take_approved_state",
    ),
    Breakage(
        condition="host_stays_within_an_epoch",
        left_out="the host of the group state it holds",
        part="action take_state_as_member(",
        rule=" & keeps_the_host(d, s)",
        without="",
        step="take_state_as_member",
    ),
    Breakage(
        condition="bootstrapping_grants_no_transfers",
        left_out="the group membership of the sender",
        part="action open_transfer(",
        rule="in_group(d)",
        without="active(d)",
        step="open_transfer",
    ),
    Breakage(
        condition="stopped_for_good",
        left_out="the check that the device has not stopped",
        part="action start_session(",
        rule="active(d) & ",
        without="",
        step="start_session",
    ),
    Breakage(
        condition="no_exchange_with_itself",
        left_out="the peer whose session the device holds and has answered",
        part="action hold_pipe(",
        rule="""peer_session(d, n) & checks_over(d, g);
    require ~pipe(d, n, g) & own_encapsulation(d, n, g, own) & """,
        without="""checks_over(d, g);
    require ~pipe(d, n, g) & """,
        step="hold_pipe",
    ),
    Breakage(
        condition="receiver_transfer_is_of_this_session_and_state",
        left_out="the end of transfers at a new group state",
        part="action hold_state(",
        rule=";\n    call end_transfers(d)",
        without="",
        step="take_state_as_member",
    ),
    Breakage(
        condition="sender_transfer_is_of_this_session_and_state",
        left_out="the end of transfers at a new session",
        part="action end_session(",
        rule=";\n    call end_transfers(d)",
        without="",
        step="start_session",
    ),
    Breakage(
        condition="accepted_data_is_made_by_the_sender",
        left_out="the data packet itself",
        part="action take_data(",
        rule="    require data_packet(n, m, state_group(s), state_number(s), t, p, f);\n",
        without="",
        step="take_data",
    ),
    Breakage(
        condition="linked_devices_have_common_keys",
        left_out="the keys that an answer it takes gives a device",
        part="action finish_answer(",
        rule="pipe(d, n, g) & ",
        without="",
        step="finish_answer",
    ),
    Breakage(
        condition="within_length_and_limit",
        left_out="the limit of the receiver",
        part="action take_data(",
        rule="    require taken_limit(d, n, t, L) -> p <= L;\n",
        without="",
        step="take_data",
    ),
    Breakage(
        condition="no_packet_below_the_threshold",
        left_out="the threshold of packet numbers",
        part="action take_data(",
        rule=" & ~packet_forgotten(d, n, t, p)",
        without="",
        step="take_data",
    ),
    Breakage(
        condition="no_sequence_number_is_used_twice",
        left_out="the comparison with the sequence numbers already used",
        part="definition seals_next(",
        rule="\n    & (forall R. sequence_number_used(D, K, R) -> R < Q)",
        without="",
        step="send_data",
    ),
    Breakage(
        condition="ended_sessions_stay_unexposed",
        left_out="the erasure of the keys of ended sessions",
        part="action attacker_compromises_device(",
        rule="| current_session(d, M)",
        without="| begun_by_device(M) & session_device(M) = d",
        step="attacker_compromises_device",
    ),
    Breakage(
        condition="boot_count_is_the_highest_used",
        left_out="the stored boot count",
        part="action begin_session(",
        rule=";\n    own_boot_count(d) := session_boot_count(m)",
        without="",
        step="start_session",
    ),
    Breakage(
        condition="each_session_has_a_higher_boot_count",
        left_out="the comparison with the stored boot count",
        part="definition fresh_session(",
        rule=" & own_boot_count(D) < session_boot_count(M)",
        without="",
        step="start_session",
    ),
    Breakage(
        condition="boot_count_is_stored_before_it_is_announced",
        left_out="that the boot count is stored first",
        part="action begin_session(",
        rule="    own_boot_count(d) := session_boot_count(m)",
        without="    call announce(d, m)",
        step="start_session",
    ),
    Breakage(
        condition="uncompromised_device_makes_no_evidence",
        left_out="the higher boot count of a new session",
        part="definition fresh_session(",
        rule=" & own_boot_count(D) < session_boot_count(M)",
        without="",
        step="start_session",
    ),
    Breakage(
        condition="only_copied_keys_are_refused",
        left_out="the difference between the two announcements",
        part="action take_evidence(",
        rule=" & n1 ~= n2",
        without="",
        step="take_evidence",
    ),
    Breakage(
        condition="refused_for_good",
        left_out="the memory of copied keys",
        part="action take_session(",
        rule="    require ~refuses(d, session_device(n));\n",
        without="",
        step="take_session",
    ),
    Breakage(
        condition="only_copied_keys_are_revoked",
        left_out="the evidence for a revocation",
        part="action issue_certificate(",
        rule="require certificate_revokes(c, X) <-> refuses(d, X) & state_names(s, X)",
        without="require refuses(d, X) & state_names(s, X) -> certificate_revokes(c, X)",
        step="issue_certificate",
    ),
    Breakage(
        condition="ready_only_with_a_certificate_of_this_session",
        left_out="the need for a certificate in each session",
        part="action end_session(",
        rule="    ready(d) := ready(d) & role(d) = host;\n",
        without="",
        step="start_session",
    ),
    Breakage(
        condition="no_transfer_to_a_member_before_ready",
        left_out="the need for a certificate at the sender",
        part="action open_transfer(",
        rule=" & certified_to_open(d, s, session_device(n))",
        without="",
        step="open_transfer",
    ),
    Breakage(
        condition="no_transfer_from_a_member_before_ready",
        left_out="the need for a certificate at the receiver",
        part="action take_setup(",
        rule=" & certified_to_take(d, s, session_device(n))",
        without="",
        step="take_setup",
    ),
    Breakage(
        condition="next_epoch_is_made_by_the_owner",
        left_out="the signature of the recovery key",
        part="action attacker_updates_key(",
        rule="    require attacker_knows_owner_key(group_confirming_key(h));\n",
        without="",
        step="attacker_updates_key",
    ),
    Breakage(
        condition="owner_key_approves_states_of_its_epoch_alone",
        left_out="that the group owner signs with the owner key it confirmed for the epoch",
        part="action approve_first_state(",
        rule="owner_confirmed(g, k) & ",
        without="",
        step="approve_first_state",
    ),
    Breakage(
        condition="held_owner_key_is_of_the_held_epoch",
        left_out="that the owner key goes with its epoch",
        part="action hold_group(",
        rule="    holds_owner_key(d, K) := false;\n",
        without="",
        step="take_owner_key_update",
    ),
    Breakage(
        condition="owner_key_is_confirmed_in_an_epoch_the_host_reached",
        left_out="the owner key update that comes before the confirmation",
        part="action confirm_owner_key(",
        rule="held_group(d, g) & ",
        without="",
        step="confirm_owner_key",
    ),
    Breakage(
        condition="held_owner_key_guards_the_group_state",
        left_out="the owner signature of the group state",
        part="action take_state_as_member(",
        rule=" & state_signed(s, k)",
        without="",
        step="take_state_as_member",
    ),
    Breakage(
        condition="device_takes_one_owner_key_in_an_epoch",
        left_out="the owner key that the device holds already",
        part="definition verifies_with(",
        rule="\n    & (forall L. held_group(D, G) & holds_owner_key(D, L) -> L = K)",
        without="",
        step="take_state_as_member",
    ),
    Breakage(
        condition="epochs_are_passed_in_order",
        left_out="the signature of the owner key update",
        part="action take_owner_key_update(",
        rule=" & update_signed(g, h)",
        without="",
        step="take_owner_key_update",
    ),
    Breakage(
        condition="approved_state_waits_on_the_host",
        left_out="that a device drops what was approved on it when it stops being the host",
        part="action take_state_as_member(",
        rule="call leave_host_role(d);\n            call drop_approved(d)\n",
        without="call leave_host_role(d)\n",
        step="take_state_as_member",
    ),
    Breakage(
        condition="host_is_made_by_approval_on_it",
        left_out="the approval on this device",
        part="action take_approved_state(",
        rule="approved_state(d, s) & ",
        without="",
        step="take_approved_state",
    ),
    Breakage(
        condition="host_group_is_made_by_the_owner",
        left_out="the recovery key proof of the group copy",
        part="action check_copy(",
        rule="proof_signed(g) & ",
        without="",
        step="take_copy_as_new_device",
    ),
    Breakage(
        condition="owner_approves_one_state_under_a_number",
        left_out="the one device for the first number of an epoch",
        part="action approve_first_state(",
        rule="    require first_state_approved_on(g, X) -> X = d;\n",
        without="",
        step="approve_first_state",
    ),
    Breakage(
        condition="one_owner_key_is_confirmed_with_a_key",
        left_out="that the group owner confirms once with a key",
        part="action confirm_owner_key(",
        rule="    require ~owner_confirmed(owned, X);\n",
        without="",
        step="confirm_owner_key",
    ),
    Breakage(
        condition="owner_key_is_confirmed_in_one_epoch",
        left_out="that the owner key of each epoch is new",
        part="action confirm_owner_key(",
        rule="    require owner_confirmed(G, X) -> X ~= k;\n",
        without="",
        step="confirm_owner_key",
    ),
    Breakage(
        condition="owner_names_one_host_in_an_epoch",
        left_out="the one device for the first number of an epoch",
        part="action approve_first_state(",
        rule="    require first_state_approved_on(g, X) -> X = d;\n",
        without="",
        step="approve_first_state",
    ),
    Breakage(
        condition="host_without_state_has_no_session",
        left_out="the end of the session at the owner key update",
        part="action take_approved_update_without_state(",
        rule="    call end_session(d);\n",
        without="",
        step="take_approved_update_without_state",
    ),
    Breakage(
        condition="state_is_saved_before_it_spreads",
        left_out="the wait for the saved copy",
        part="action approve_first_state(",
        rule="    approved_state(d, s) := true;\n",
        without="    approved_state(d, s) := true;\n    state_signed(s, k) := true;\n",
        step="approve_first_state",
    ),
    Breakage(
        condition="update_is_saved_before_it_spreads",
        left_out="the wait for the saved copy",
        part="action approve_owner_key_update(",
        rule="    approved_update(d, h) := true;\n",
        without="    approved_update(d, h) := true;\n    update_signed(g, h) := true;\n",
        step="approve_owner_key_update",
    ),
    Breakage(
        condition="waiting_device_is_a_group_member",
        left_out="that the device goes on in its session",
        part="action take_update_unavailable(",
        rule="    waits_for_updates(d) := true;\n",
        without="    call stop(d);\n    waits_for_updates(d) := true;\n",
        step="take_update_unavailable",
    ),
    Breakage(
        condition="closure_is_approved_by_the_owner",
        left_out="the signature of the group closure",
        part="action take_closure(",
        rule=" & closure_signed(g)",
        without="",
        step="take_closure",
    ),
    Breakage(
        condition="closure_ends_the_group",
        left_out="the role after the group closure",
        part="action take_closure(",
        rule="        role(d) := host_after_closure;\n",
        without="",
        step="take_closure",
    ),
    Breakage(
        condition="host_after_closure_has_no_transfers",
        left_out="the end of the session at the group closure",
        part="action take_closure(",
        rule="        call end_session(d);\n",
        without="",
        step="take_closure",
    ),
    Breakage(
        condition="first_number_is_approved_once_on_a_device",
        left_out="the check that the epoch has no group state yet",
        part="action approve_first_state(",
        rule=" & state_group(T) ~= g",
        without="",
        step="approve_first_state",
    ),
    Breakage(
        condition="next_number_is_approved_once_on_a_device",
        left_out="the number after that of the group state it holds",
        part="action approve_next_state(",
        rule="    require next_state_number(state_number(t), state_number(s));\n",
        without="",
        step="approve_next_state",
    ),
    Breakage(
        condition="update_is_signed_for_a_group_of_the_owner",
        left_out="the host or a checked group copy on the device",
        part="action approve_owner_key_update(",
        rule="owner_can_sign_on(d) & ",
        without="",
        step="approve_owner_key_update",
    ),
    Breakage(
        condition="owner_key_is_confirmed_for_a_group_of_the_owner",
        left_out="the host or a device that is to become the host",
        part="action confirm_owner_key(",
        rule="    require role(d) = host | role(d) = host_without_state & ~copy_is_behind(d);\n",
        without="",
        step="confirm_owner_key",
    ),
    Breakage(
        condition="group_is_updated_once_on_the_host",
        left_out="the wait for the update that was approved before",
        part="action approve_owner_key_update(",
        rule=" & ~approved_update(d, H)",
        without="",
        step="approve_owner_key_update",
    ),
    Breakage(
        condition="closure_is_signed_for_a_group_of_the_owner",
        left_out="the host or a checked group copy on the device",
        part="action sign_group_closure(",
        rule="    require owner_can_sign_on(d) | role(d) = host_without_state;\n",
        without="",
        step="sign_group_closure",
    ),
    Breakage(
        condition="copied_key_is_not_bootstrapped",
        left_out="the memory of copied keys",
        part="action bootstrap_device(",
        rule="    require ~refuses(h, d);\n",
        without="",
        step="bootstrap_device",
    ),
    Breakage(
        condition="copied_keys_are_revoked",
        left_out="the keys that the host holds by a reference alone",
        part="action issue_certificate(",
        rule="<-> refuses(d, X)",
        without="<-> keeps_evidence(d, X)",
        step="issue_certificate",
    ),
    Breakage(
        condition="new_state_starts_without_suspensions",
        left_out="the empty list of suspensions in a first certificate",
        part="action issue_certificate(",
        rule="    require ~holds_certificate(d) -> ~certificate_suspends(c, X);\n",
        without="",
        step="issue_certificate",
    ),
    Breakage(
        condition="update_unavailable_taken_at_most_once",
        left_out="the sequence numbers of the packets it has taken",
        part="action take_update_unavailable(",
        rule="    require update_unavailable_taken(d, k, R) -> R < q;\n",
        without="",
        step="take_update_unavailable",
    ),
    Breakage(
        condition="no_transfer_while_suspended",
        left_out="the suspensions of the certificate",
        part="action open_transfer(",
        rule="~certificate_suspends(C, d) & ",
        without="",
        step="open_transfer",
    ),
    Breakage(
        condition="no_packet_while_suspended",
        left_out="the suspensions of the certificate",
        part="action send_data(",
        rule="~certificate_suspends(C, d) & ",
        without="",
        step="send_data",
    ),
    Breakage(
        condition="transfer_taken_at_most_once",
        left_out="the memory of taken transfers",
        part="action take_setup(",
        rule="~transfer_taken(d, n, t) & ",
        without="",
        step="take_setup",
    ),
    Breakage(
        condition="no_new_transfer_below_the_threshold",
        left_out="the threshold of transfer numbers",
        part="action take_setup(",
        rule=" & ~transfer_number_refused(d, n, t)",
        without="",
        step="take_setup",
    ),
    Breakage(
        condition="no_transfer_from_a_suspended_sender",
        left_out="the suspensions of the certificate",
        part="action take_setup(",
        rule="~certificate_suspends(C, session_device(n))\n                              & ",
        without="",
        step="take_setup",
    ),
    Breakage(
        condition="no_transfer_from_a_revoked_sender",
        left_out="the key revocations of the certificate",
        part="action take_setup(",
        rule="\n                              & ~certificate_revokes(C, session_device(n))",
        without="",
        step="take_setup",
    ),
    Breakage(
        condition="packet_taken_at_most_once",
        left_out="the memory of taken packets",
        part="action take_data(",
        rule="~packet_taken(d, n, t, p) & ",
        without="",
        step="take_data",
    ),
    Breakage(
        condition="no_packet_from_a_suspended_sender",
        left_out="the suspensions of the certificate",
        part="action take_data(",
        rule="~certificate_suspends(C, session_device(n))\n                              & ",
        without="",
        step="take_data",
    ),
    Breakage(
        condition="no_packet_from_a_revoked_sender",
        left_out="the key revocations of the certificate",
        part="action take_data(",
        rule="\n                              & ~certificate_revokes(C, session_device(n))",
        without="",
        step="take_data",
    ),
)

# In the words of the model, a condition on an ordered type, what it says and whether it holds.
START_CONTROL = ("control_start", "false", "the axioms hold together and the start exists", "FAIL")
ORDER_CONTROLS = (
    ("control_at_most_is_more_than_less", "X:epoch <= Y -> X < Y", "`<=` is not `<`", "FAIL"),
    ("control_at_most_is_not_anything", "X:epoch <= Y", "`<=` does not always hold", "FAIL"),
    (
        "control_at_most_is_less_or_equal",
        "X:epoch <= Y <-> (X < Y | X = Y)",
        "`<=` is less or equal",
        "PASS",
    ),
)


def with_false_at_the_end(model: str, step: str) -> tuple[str, list[str]]:
    _, end = part_of(model, f"action {step}(")
    name = f"control_{step}"
    return model[:end] + f";\n    assert [{name}] false" + model[end:], [name]


def with_false_in_branches(model: str, step: str) -> tuple[str, list[str]]:
    """Puts `assert false` at the end of each branch of a step, whose braces are indented once."""
    begin, end = part_of(model, f"action {step}(")
    names: list[str] = []
    lines: list[str] = []
    in_otherwise = False
    for line in model[begin:end].split("\n"):
        if re.match(r"^    \}", line):
            names.append(f"control_{step}_branch_{'otherwise' if in_otherwise else 'then'}")
            in_otherwise = "else" in line
            lines[-1] += ";"
            lines.append(f"        assert [{names[-1]}] false")
        lines.append(line)
    return model[:begin] + "\n".join(lines) + model[end:], names


def check_start_and_order(model: str, folder: Path, report: Report) -> None:
    conditions = [START_CONTROL, *ORDER_CONTROLS]
    added = "".join(f"invariant [{name}] {text}\n" for name, text, _, _ in conditions)
    results = run_ivy(model + added, "control_start", folder)
    for name, _, says, expected in conditions:
        report.add(f"start {name}", says, results.get((START, name)), expected)


def check_steps(model: str, addresses: dict[str, str], jobs: int, folder: Path, report: Report) -> None:
    def results_of(step: str) -> list[tuple[str, str | None]]:
        results = []
        for change in (with_false_at_the_end, with_false_in_branches):
            variant, names = change(model, step)
            if names:
                found = run_ivy(variant, names[0], folder, step)
                results += [(name, found.get((step, name))) for name in names]
        return results

    for step, results in run_together(jobs, results_of, EXPORTED_STEP.findall(model)):
        for name, result in results:
            report.add(f"step {name}", addresses[step], result)


def check_breakages(model: str, addresses: dict[str, str], jobs: int, folder: Path, report: Report) -> None:
    broken = {breakage.condition for breakage in BREAKAGES}
    if missed := set(properties_of(model)) ^ broken:
        raise ModelError(f"not one breakage for each property: {', '.join(sorted(missed))}")

    def result_of(breakage: Breakage) -> str | None:
        name = f"breakage_{breakage.condition}"
        variant = without_rule(model, breakage.part, breakage.rule, breakage.without)
        results = run_ivy(variant, name, folder, breakage.step)
        return results.get((breakage.step, breakage.condition))

    for breakage, result in run_together(jobs, result_of, BREAKAGES):
        report.add(
            f"breakage {breakage.condition}",
            addresses[breakage.condition],
            result,
            when=f"the model leaves out {breakage.left_out}",
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", maxsplit=1)[0])
    parser.add_argument("--model", type=Path, default=MODEL)
    parser.add_argument("--jobs", type=int, default=default_jobs(), help="checks at a time")
    parser.add_argument("--keep", type=Path, help="keep the variants and the output here")
    arguments = parser.parse_args()
    model = arguments.model.read_text(encoding="utf-8")
    report = Report()
    try:
        addresses = addresses_of(model)
    except ModelError as error:
        report.add_error(error)
        return report.end("controls")
    with tempfile.TemporaryDirectory() as temporary:
        folder = arguments.keep or Path(temporary)
        folder.mkdir(parents=True, exist_ok=True)
        for part, check in (
            ("start and order", partial(check_start_and_order, model, folder, report)),
            ("steps", partial(check_steps, model, addresses, arguments.jobs, folder, report)),
            ("breakages", partial(check_breakages, model, addresses, arguments.jobs, folder, report)),
        ):
            time_part(report, part, check)
    return report.end("controls")


if __name__ == "__main__":
    sys.exit(main())

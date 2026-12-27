#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Shows that what the properties of bus.ivy speak about does happen, from the start of the model.

A run is a list of steps from the creation of the group on. Its guards are assumed one after
another, and the condition `false` is asked for at the end: the tool refuses it exactly when the
whole run is possible, and its counterexample is such a run. The assertions inside the steps are
left out: the proof is about them. Every step of the model is in at least one run.

A loss is a run in the model without one of the rules that bring two devices to common keys: it ends
in a state that linked_devices_have_common_keys forbids, so the property is lost without the rule.

Prints one PASS or FAIL line for each run and each loss, PASS meaning that the run is possible, and at the end
ALL PASS or SOME FAILED. For a run that is not possible it says which step stops it and which
guards of that step do.

Run: python3 models/bus-ivy/bus_ivy_reachability.py [--jobs N] [--model FILE] [--keep DIRECTORY]
It needs ivy_check of the package ms-ivy on the PATH.
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
import time
from dataclasses import dataclass
from functools import partial
from itertools import combinations
from pathlib import Path

from bus_ivy_model import (
    EXPORTED_STEP,
    MODEL,
    PROPERTIES_BEGIN,
    RUN_ADDRESS,
    START,
    ModelError,
    Report,
    default_jobs,
    part_of,
    run_ivy,
    run_together,
    time_part,
    without_rule,
)

RUN_END = "run_ends"
GUARD = re.compile(r"^    require [^;]*;\n", re.MULTILINE)
ASSERTION = re.compile(r"^    assert [^;]*;\n", re.MULTILINE)
PARAMETERS = re.compile(r"^action (\w+)\(([^)]*)\)", re.MULTILINE)
CALL = re.compile(r"(\w+)\(([^)]*)\)")
# Two names of one of these types name two different things in a run.
DISTINCT_TYPES = ("device", "group", "owner_key", "group_state", "certificate", "session")


@dataclass(frozen=True)
class Run:
    """Steps in their order, and what is true after them."""

    name: str
    address: str
    steps: str
    then: str


@dataclass(frozen=True)
class Loss:
    """A run that ends without common keys once one rule is taken away from a part of the model."""

    run: Run
    left_out: str
    part: str  # the first words of the declaration that has the rule
    rule: str
    without: str


def owner_key_of(group: str) -> str:
    """The owner key that the group owner confirms for an epoch has the name of the Group."""
    return group.replace("_group", "_owner_key")


def confirm_key(device: str, group: str) -> str:
    return f"\nconfirm_owner_key({device}, {group}, {owner_key_of(group)}, {group})\n"


def approve_state(host: str, group: str, state: str, session: str, after: str = "") -> str:
    """The group owner approves a group state on a device, which takes it once the copy is saved.

    Before the first group state of an epoch it confirms the owner key of the epoch there.
    """
    key = owner_key_of(group)
    approval = (
        f"approve_next_state({host}, {group}, {after}, {state}, {key})"
        if after
        else f"{confirm_key(host, group)} approve_first_state({host}, {group}, {state}, {key})"
    )
    return f"""
        {approval}
        save_state_copy({host}, {state})
        take_approved_state({host}, {state}, {session})
    """


def approve_update(device: str, group: str, next_group: str) -> str:
    """The group owner approves an owner key update on a device, and the copy is saved."""
    return f"""
        approve_owner_key_update({device}, {group}, {next_group}, {group})
        save_update_copy({device}, {group}, {next_group})
    """


def update_key_on_the_host(host: str, group: str, next_group: str, session: str) -> str:
    return (
        approve_update(host, group, next_group)
        + f"take_approved_update_as_host({host}, {group}, {next_group}, {session})"
    )


def become_host(device: str, state: str, session: str) -> str:
    """A device that has a group copy becomes the host in the second epoch."""
    return (
        approve_update(device, "first_group", "second_group")
        + f"take_approved_update_without_state({device}, first_group, second_group)"
        + approve_state(device, "second_group", state, session)
    )


def take_next_state_on_all(state: str, next_state: str, new: str = "") -> str:
    """The host, the lamp and the switch take the next group state of the first epoch.

    `new` begins the names of the sessions that the lamp and the switch begin with it, if they do.
    """
    return (
        approve_state("hub", "first_group", next_state, "hub_session", after=state)
        + f"""
        take_state_as_member(lamp, first_group, {next_state}, first_owner_key, {new}lamp_session)
        take_state_as_member(switch, first_group, {next_state}, first_owner_key, {new}switch_session)
    """
    )


def device_of(session: str) -> str:
    """A session has the name of its device; `next_` stands before that of a later session."""
    return session.removeprefix("next_").removesuffix("_session")


def link(one_session: str, other_session: str, state: str, group: str = "first_group", again: str = "") -> str:
    """Two devices hold a pipe: one takes the announcement of the other and answers it first.

    `again` begins the names of the encapsulations and keys of a pipe that comes back between two
    sessions.
    """
    one, other = device_of(one_session), device_of(other_session)
    from_one, from_other = f"{again}{one}_encapsulation_for_{other}", f"{again}{other}_encapsulation_for_{one}"
    key, other_key = f"{again}{one}_to_{other}_key", f"{again}{other}_to_{one}_key"
    return f"""
        announce_session({other}, {other_session})
        take_session({one}, {state}, {other_session}, {group})
        address_session({one}, {one_session}, {other_session}, {group}, {from_one})
        take_session({other}, {state}, {one_session}, {group})
        address_session({other}, {other_session}, {one_session}, {group}, {from_other})
        hold_pipe({one}, {one_session}, {other_session}, {group}, {from_one}, {from_other},
                  {key}, {other_key})
        hold_pipe({other}, {other_session}, {one_session}, {group}, {from_other}, {from_one},
                  {other_key}, {key})
    """


# All that the lamp and the switch sent each other in their first sessions has come to its end.
ALL_IS_DELIVERED = (
    "announcement_is_out(lamp_session) & announcement_is_out(switch_session)"
    " & ~announcement_on_the_way(lamp_session, switch) & ~announcement_on_the_way(switch_session, lamp)"
    " & ~answer_on_the_way(lamp_session, switch_session, first_group)"
    " & ~answer_on_the_way(switch_session, lamp_session, first_group)"
)


def keys_are_due_in(state: str) -> str:
    """What linked_devices_have_common_keys asks before it promises common keys to these two."""
    return (
        f"meet(lamp, {state}, switch, {state}) & keys_are_good(lamp, {state}, switch, {state})"
        f" & held_group(lamp, first_group) & {ALL_IS_DELIVERED}"
        " & current_session(lamp, lamp_session) & current_session(switch, switch_session)"
    )


COMMON_KEYS = (
    "seals_with(lamp, lamp_to_switch_key) & opens_with(switch, lamp_to_switch_key)"
    " & seals_with(switch, switch_to_lamp_key) & opens_with(lamp, switch_to_lamp_key)"
)

CREATE_GROUP = "create_group(hub)" + approve_state("hub", "first_group", "first_state", "hub_session")

BOOTSTRAP_LAMP = CREATE_GROUP + "bootstrap_device(hub, lamp, first_state, first_owner_key, lamp_session)"

ADMIT_LAMP = (
    BOOTSTRAP_LAMP
    + approve_state("hub", "first_group", "second_state", "hub_session", after="first_state")
    + "take_state_as_member(lamp, first_group, second_state, first_owner_key, lamp_session)"
)

ADMIT_LAMP_AND_SWITCH = (
    BOOTSTRAP_LAMP
    + "bootstrap_device(hub, switch, first_state, first_owner_key, switch_session)"
    + take_next_state_on_all("first_state", "second_state")
)

# The switch and the lamp have a pipe, and the third group state no longer links them: each sees it in
# the line of the other.
TAKE_LINK_AWAY = (
    ADMIT_LAMP_AND_SWITCH
    + link("switch_session", "lamp_session", "second_state")
    + take_next_state_on_all("second_state", "third_state")
    + """
        take_line_without_permission(lamp, third_state, switch_session)
        take_line_without_permission(switch, third_state, lamp_session)
    """
)

# The switch answers the lamp in the second group state, and the hub has taken the third one.
SWITCH_ANSWERS_LAMP = (
    ADMIT_LAMP_AND_SWITCH
    + """
        announce_session(lamp, lamp_session)
        take_session(switch, second_state, lamp_session, first_group)
        address_session(switch, switch_session, lamp_session, first_group,
                        switch_encapsulation_for_lamp)
        finish_announcement(switch, switch_session, second_state, lamp_session, first_group)
    """
    + approve_state("hub", "first_group", "third_state", "hub_session", after="second_state")
)

# The lamp takes the third group state first and discards the answer beside a line of the second one.
# The switch discards the new line of the lamp, takes the third group state too and has its own
# announcement answered.
LAMP_GOES_FIRST = (
    SWITCH_ANSWERS_LAMP
    + """
        take_state_as_member(lamp, first_group, third_state, first_owner_key, lamp_session)
        discard_answer(lamp, lamp_session, third_state, switch_session)
        announce_session(lamp, lamp_session)
        discard_announcement(switch, second_state, lamp_session)
        take_state_as_member(switch, first_group, third_state, first_owner_key, switch_session)
        announce_session(switch, switch_session)
        take_session(lamp, third_state, switch_session, first_group)
        address_session(lamp, lamp_session, switch_session, first_group,
                        lamp_encapsulation_for_switch)
        finish_announcement(lamp, lamp_session, third_state, switch_session, first_group)
        hold_pipe(switch, switch_session, lamp_session, first_group, switch_encapsulation_for_lamp,
                  lamp_encapsulation_for_switch, switch_to_lamp_key, lamp_to_switch_key)
        finish_answer(switch, switch_session, third_state, lamp_session, first_group)
    """
)

# The switch takes the third group state first. The lamp discards what comes beside the new line,
# takes the third group state too and announces its session again.
SWITCH_GOES_FIRST = (
    SWITCH_ANSWERS_LAMP
    + """
        take_state_as_member(switch, first_group, third_state, first_owner_key, switch_session)
        announce_session(switch, switch_session)
        discard_announcement(lamp, second_state, switch_session)
        discard_answer(lamp, lamp_session, second_state, switch_session)
        take_state_as_member(lamp, first_group, third_state, first_owner_key, lamp_session)
        announce_session(lamp, lamp_session)
        finish_announcement(switch, switch_session, third_state, lamp_session, first_group)
    """
)

# The third group state takes the link away and the fourth one gives it back. The lamp sees that in
# the line of the switch and ends the pipe; the switch, which gets the line of the lamp too early,
# keeps it.
ONE_END_LOSES_THE_PIPE = (
    approve_state("hub", "first_group", "third_state", "hub_session", after="second_state")
    + """
        take_state_as_member(lamp, first_group, third_state, first_owner_key, lamp_session)
        announce_session(lamp, lamp_session)
        discard_announcement(switch, second_state, lamp_session)
        take_state_as_member(switch, first_group, third_state, first_owner_key, switch_session)
        announce_session(switch, switch_session)
        take_line_without_permission(lamp, third_state, switch_session)
        discard_announcement(lamp, third_state, switch_session)
    """
    + approve_state("hub", "first_group", "fourth_state", "hub_session", after="third_state")
    + """
        take_state_as_member(lamp, first_group, fourth_state, first_owner_key, next_lamp_session)
        take_state_as_member(switch, first_group, fourth_state, first_owner_key, switch_session)
    """
)

# The switch has opened a packet of the pipe before, so it keeps no answer.
LINK_COMES_BACK = (
    ADMIT_LAMP_AND_SWITCH
    + link("switch_session", "lamp_session", "second_state")
    + """
        send_line(lamp, switch_session, first_group, lamp_to_switch_key, first_sequence_number)
        open_first_packet(switch, lamp_to_switch_key, first_sequence_number)
    """
    + ONE_END_LOSES_THE_PIPE
)

# The lamp has answered the switch and does not hold the keys of the pipe yet.
LINK_COMES_BACK_BEFORE_THE_KEYS = (
    ADMIT_LAMP_AND_SWITCH
    + """
        announce_session(switch, switch_session)
        take_session(lamp, second_state, switch_session, first_group)
        address_session(lamp, lamp_session, switch_session, first_group,
                        lamp_encapsulation_for_switch)
        take_session(switch, second_state, lamp_session, first_group)
        address_session(switch, switch_session, lamp_session, first_group,
                        switch_encapsulation_for_lamp)
        hold_pipe(switch, switch_session, lamp_session, first_group, switch_encapsulation_for_lamp,
                  lamp_encapsulation_for_switch, switch_to_lamp_key, lamp_to_switch_key)
    """
    + ONE_END_LOSES_THE_PIPE
)

# Each announces its session beside its line in the fourth group state, and the lamp, which has gone
# on with its session, answers the switch with a new encapsulation.
LAMP_ANSWERS_AGAIN = """
    announce_session(lamp, lamp_session)
    finish_announcement(switch, switch_session, fourth_state, lamp_session, first_group)
    announce_session(switch, switch_session)
    take_session(lamp, fourth_state, switch_session, first_group)
    address_session(lamp, lamp_session, switch_session, first_group, new_lamp_encapsulation_for_switch)
    finish_announcement(lamp, lamp_session, fourth_state, switch_session, first_group)
    finish_answer(switch, switch_session, fourth_state, lamp_session, first_group)
"""

# A group member takes the copy with the group state it holds.
LAMP_TAKES_COPY = """
    take_copy_as_member(lamp, first_group, first_group, second_state, first_owner_key, first_group,
                        first_group, lamp_session)
"""

# The host has moved to the second epoch, and the key that began the epoch is stolen after that.
STEAL_CONFIRMING_KEY = (
    ADMIT_LAMP
    + update_key_on_the_host("hub", "first_group", "second_group", "next_hub_session")
    + "attacker_steals_confirming_key(second_group)"
)

# With that key a thief gives the lamp an owner key of its own.
CONFIRM_FORGED_KEY = (
    STEAL_CONFIRMING_KEY
    + """
        attacker_steals_owner_key(first_group, first_owner_key)
        attacker_confirms_owner_key(second_group, first_owner_key)
        take_owner_key_update(lamp, first_group, second_group, next_lamp_session)
        take_owner_key(lamp, second_group, first_owner_key)
    """
)

# The host has moved to the second epoch and no longer keeps the update that leads there.
LAMP_WAITS = (
    ADMIT_LAMP
    + update_key_on_the_host("hub", "first_group", "second_group", "next_hub_session")
    + "drop_owner_key_updates(hub, oldest_kept_epoch)"
    + link("next_hub_session", "lamp_session", "second_state")
    + """
        send_update_unavailable(hub, next_hub_session, lamp_session, first_group, hub_to_lamp_key,
                                first_sequence_number)
        take_update_unavailable(lamp, lamp_session, second_state, next_hub_session, first_group,
                                hub_to_lamp_key, first_sequence_number)
    """
)

# The attacker has the keys of the hub and a pipe with the lamp under them.
CAPTURE_HUB = """
    attacker_compromises_device(hub)
    attacker_addresses(hub_session, lamp_session, first_group, attacker_encapsulation)
    take_session(lamp, second_state, hub_session, first_group)
    address_session(lamp, lamp_session, hub_session, first_group, lamp_encapsulation)
    hold_pipe(lamp, lamp_session, hub_session, first_group, lamp_encapsulation,
              attacker_encapsulation, lamp_to_hub_key, hub_to_lamp_key)
"""

# Two sessions of the switch under one boot count: its key is copied.
COPY_KEY_OF_THE_SWITCH = """
    attacker_compromises_device(switch)
    attacker_begins_session(switch_session)
    attacker_announces(switch_session, first_group)
    attacker_begins_session(copied_session)
    attacker_announces(copied_session, first_group)
"""

RUNS = (
    Run(
        name="group_is_created",
        address="Group Life Cycle, step 1: the first host certifies the first group state",
        steps=CREATE_GROUP + "issue_certificate(hub, first_state, first_certificate)",
        then="role(hub) = host & ready(hub) & held_state(hub, first_state)",
    ),
    Run(
        name="last_session_ends",
        address="Assumption 4: a device stops after the session of the largest boot count",
        steps=CREATE_GROUP + "end_last_session(hub)",
        then="was_stopped(hub)",
    ),
    Run(
        name="copied_own_key_stops_the_device",
        address="goal 8: a device that sees its own key used elsewhere stops",
        steps=CREATE_GROUP
        + """
            attacker_compromises_device(hub)
            attacker_begins_session(copied_session)
            attacker_announces(copied_session, first_group)
            raise_boot_count(hub, copied_session, first_group, raised_session)
        """,
        then="was_stopped(hub)",
    ),
    Run(
        name="compromised_host_bootstraps_a_device",
        address="goal 8: a new device can meet a compromised host",
        steps=CREATE_GROUP
        + """
            attacker_compromises_device(hub)
            attacker_bootstraps_device(lamp, first_state, first_owner_key, lamp_session)
        """,
        then="role(lamp) = bootstrapped & ~bootstrapped_by_host(hub, lamp)",
    ),
    Run(
        name="lost_host_is_replaced_by_a_new_device",
        address="goal 10: a new device becomes the host from a copy, the former host is removed",
        steps=CREATE_GROUP
        + """
            take_copy_as_new_device(spare_hub, first_group, first_state, first_owner_key,
                                    first_group, first_group)
        """
        + become_host("spare_hub", "recovery_state", "spare_hub_session")
        + """
            issue_certificate(spare_hub, recovery_state, recovery_certificate)
            take_removal(hub, first_group, recovery_state, second_owner_key)
        """,
        then="role(spare_hub) = host & ready(spare_hub) & was_stopped(hub)",
    ),
    Run(
        name="host_is_replaced_by_a_bootstrapped_device",
        address="goal 10: a bootstrapped device becomes the host, which learns it from a group state",
        steps=BOOTSTRAP_LAMP
        + """
            take_copy_as_member(lamp, first_group, first_group, first_state, first_owner_key,
                                first_group, first_group, lamp_session)
            sign_group_closure(lamp, first_group, first_group)
        """
        + become_host("lamp", "second_state", "next_lamp_session")
        + "take_state_as_member(hub, first_group, second_state, second_owner_key, next_hub_session)",
        then="role(lamp) = host & role(hub) = group_member & held_state(hub, second_state)"
        " & ~state_names(first_state, lamp)",
    ),
    Run(
        name="host_is_replaced_by_a_group_member",
        address="goal 10: a group member becomes the host and certifies for the former one",
        steps=ADMIT_LAMP
        + LAMP_TAKES_COPY
        + become_host("lamp", "third_state", "next_lamp_session")
        + """
            issue_certificate(lamp, third_state, third_certificate)
            take_owner_key_update(hub, first_group, second_group, next_hub_session)
            take_state_as_member(hub, second_group, third_state, second_owner_key, next_hub_session)
        """
        + link("next_lamp_session", "next_hub_session", "third_state", "second_group")
        + """
            send_certificate(lamp, next_lamp_session, next_hub_session, second_group,
                             third_certificate, lamp_to_hub_key, first_sequence_number)
            take_certificate(hub, next_hub_session, third_state, next_lamp_session, second_group,
                             third_certificate)
        """,
        then="role(lamp) = host & role(hub) = group_member & ready(hub)",
    ),
    Run(
        name="member_takes_a_copy_with_a_later_epoch",
        address="goal 10: a group member that fell behind takes a copy and becomes the host",
        steps=ADMIT_LAMP
        + update_key_on_the_host("hub", "first_group", "second_group", "next_hub_session")
        + """
            take_copy_as_member(lamp, first_group, second_group, second_state, first_owner_key,
                                first_group, second_group, next_lamp_session)
        """
        + approve_update("lamp", "second_group", "third_group")
        + "take_approved_update_without_state(lamp, second_group, third_group)"
        + approve_state("lamp", "third_group", "third_state", "last_lamp_session"),
        then="role(lamp) = host & held_group(lamp, third_group) & brings_from(lamp, first_group)",
    ),
    Run(
        name="lost_host_is_found_after_the_change",
        address="Assumption 1: an update lost with its device is the same one on the next device,"
        " and the former host learns of the new one",
        steps=ADMIT_LAMP
        + "approve_owner_key_update(hub, first_group, second_group, first_group)"
        + LAMP_TAKES_COPY
        + become_host("lamp", "third_state", "next_lamp_session")
        + """
            save_update_copy(hub, first_group, second_group)
            take_approved_update_as_host(hub, first_group, second_group, next_hub_session)
            take_state_as_member(hub, second_group, third_state, second_owner_key, next_hub_session)
        """,
        then="role(lamp) = host & updated_on(hub, first_group, second_group)"
        " & updated_on(lamp, first_group, second_group) & role(hub) = group_member",
    ),
    Run(
        name="thief_takes_the_role_of_the_host",
        address="Residual risk: a stolen key of the epoch replaces a host that has no state of it yet",
        steps=ADMIT_LAMP
        + update_key_on_the_host("hub", "first_group", "second_group", "next_hub_session")
        + confirm_key("hub", "second_group")
        + """
            approve_first_state(hub, second_group, third_state, second_owner_key)
            attacker_steals_owner_key(second_group, second_owner_key)
            attacker_approves_state(forged_state, second_owner_key)
            take_state_as_member(hub, second_group, forged_state, second_owner_key, next_hub_session)
        """,
        then="role(hub) = group_member & held_state(hub, forged_state) & ~approved_state(hub, third_state)",
    ),
    Run(
        name="thief_removes_the_host",
        address="Residual risk: a stolen key of the epoch removes a host that has no state of it yet",
        steps=ADMIT_LAMP
        + update_key_on_the_host("hub", "first_group", "second_group", "next_hub_session")
        + confirm_key("hub", "second_group")
        + """
            attacker_steals_owner_key(second_group, second_owner_key)
            attacker_approves_state(forged_state, second_owner_key)
            take_removal(hub, second_group, forged_state, second_owner_key)
        """,
        then="was_stopped(hub) & ~owner_approved_state(forged_state)",
    ),
    Run(
        name="compromised_host_gives_an_unsaved_update_away",
        address="Assumption 5: only a compromise spreads an update before its copy is saved",
        steps=ADMIT_LAMP
        + """
            approve_owner_key_update(hub, first_group, second_group, first_group)
            attacker_compromises_device(hub)
            attacker_obtains_approved_update(hub, first_group, second_group)
            take_owner_key_update(lamp, first_group, second_group, next_lamp_session)
        """,
        then="held_group(lamp, second_group) & ~update_saved(second_group)",
    ),
    Run(
        name="evidence_passes_to_the_new_host",
        address="goal 8: a former host gives the evidence away and the new host revokes the key",
        steps=ADMIT_LAMP
        + COPY_KEY_OF_THE_SWITCH
        + """
            take_evidence(hub, second_state, switch, switch_session, first_group,
                          copied_session, first_group)
        """
        + LAMP_TAKES_COPY
        + become_host("lamp", "third_state", "next_lamp_session")
        + """
            take_owner_key_update(hub, first_group, second_group, next_hub_session)
            take_state_as_member(hub, second_group, third_state, second_owner_key, next_hub_session)
            announce_session(lamp, next_lamp_session)
            take_session(hub, third_state, next_lamp_session, second_group)
            pass_evidence(hub, switch, third_state, next_lamp_session)
            take_evidence(lamp, third_state, switch, switch_session, first_group,
                          copied_session, first_group)
            issue_certificate(lamp, third_state, revoking_certificate)
        """,
        then="certificate_revokes(revoking_certificate, switch) & refuses(hub, switch) & ~keeps_evidence(hub, switch)",
    ),
    Run(
        name="device_is_admitted",
        address="goal 2: a new device becomes a group member",
        steps=ADMIT_LAMP,
        then="role(lamp) = group_member & held_state(lamp, second_state)",
    ),
    Run(
        name="bootstrapped_device_has_a_pipe_with_the_host",
        address="axiom 2: the host exchanges packets with a device that is not a group member yet",
        steps=BOOTSTRAP_LAMP + link("hub_session", "lamp_session", "first_state"),
        then="pipe(hub, lamp_session, first_group) & ~state_names(first_state, lamp)",
    ),
    Run(
        name="owner_key_thief_approves_a_state",
        address="Residual risk: a stolen owner key approves group states of its epoch",
        steps=ADMIT_LAMP
        + """
            attacker_steals_owner_key(first_group, first_owner_key)
            attacker_approves_state(forged_state, first_owner_key)
            take_state_as_member(lamp, first_group, forged_state, first_owner_key, lamp_session)
        """,
        then="held_state(lamp, forged_state) & ~owner_approved_state(forged_state) & state_host(forged_state) = hub",
    ),
    Run(
        name="thief_names_a_host_to_a_member_new_in_the_epoch",
        address="Residual risk: a member that holds no group state of the epoch takes any host",
        steps=ADMIT_LAMP
        + update_key_on_the_host("hub", "first_group", "second_group", "next_hub_session")
        + confirm_key("hub", "second_group")
        + """
            attacker_steals_owner_key(second_group, second_owner_key)
            attacker_approves_state(forged_state, second_owner_key)
            take_owner_key_update(lamp, first_group, second_group, next_lamp_session)
            take_state_as_member(lamp, second_group, forged_state, second_owner_key,
                                 next_lamp_session)
        """,
        then="held_state(lamp, forged_state) & state_host(forged_state) ~= hub & role(hub) = host",
    ),
    Run(
        name="thief_leads_a_lagging_member_away",
        address="Residual risk: a stolen recovery key that has made its update leads a group member"
        " still in the epoch before into another branch",
        steps=STEAL_CONFIRMING_KEY
        + """
            attacker_steals_owner_key(first_group, first_owner_key)
            attacker_updates_key(first_group, forged_group)
            attacker_proves_next_owner_key(forged_group)
            attacker_confirms_owner_key(forged_group, first_owner_key)
            attacker_approves_state(forged_state, first_owner_key)
            take_state_as_member(lamp, first_group, forged_state, first_owner_key,
                                 next_lamp_session)
        """,
        then="held_state(lamp, forged_state) & held_group(lamp, forged_group)"
        " & ~owner_made_group(forged_group) & state_host(forged_state) ~= hub",
    ),
    Run(
        name="thief_closes_the_group_for_a_lagging_member",
        address="Residual risk: a stolen recovery key that has made its update closes the group for a"
        " group member still in the epoch before",
        steps=STEAL_CONFIRMING_KEY
        + """
            attacker_approves_closure(first_group)
            take_closure(lamp, first_group)
        """,
        then="was_stopped(lamp) & ~owner_approved_closure(first_group) & role(hub) = host",
    ),
    Run(
        name="thief_confirms_an_owner_key_to_a_member",
        address="Residual risk: a stolen recovery key that has made its update takes a group member that"
        " does not hold the owner key of the epoch yet",
        steps=CONFIRM_FORGED_KEY
        + approve_state("hub", "second_group", "third_state", "next_hub_session"),
        then="holds_owner_key(lamp, first_owner_key) & state_signed(third_state, second_owner_key)"
        " & confirmation_signed(second_group, second_owner_key)"
        " & ~verifies_with(lamp, second_group, second_owner_key)",
    ),
    Run(
        name="next_update_cures_a_stolen_next_owner_key",
        address="Assumption 1: a group member led away inside an epoch takes the next owner key update and"
        " the group state of the group owner",
        steps=CONFIRM_FORGED_KEY
        + update_key_on_the_host("hub", "second_group", "third_group", "third_hub_session")
        + approve_state("hub", "third_group", "third_state", "third_hub_session")
        + "take_state_as_member(lamp, second_group, third_state, third_owner_key, third_lamp_session)",
        then="held_state(lamp, third_state) & holds_owner_key(lamp, third_owner_key)"
        " & attacker_knows_owner_key(group_confirming_key(second_group))"
        " & ~attacker_knows_owner_key(group_confirming_key(third_group))",
    ),
    Run(
        name="next_update_cures_a_stolen_owner_key",
        address="Assumption 1: a group member that took a group state of a thief takes the next owner key update"
        " and the group state of the group owner",
        steps=ADMIT_LAMP
        + """
            attacker_steals_owner_key(first_group, first_owner_key)
            attacker_approves_state(forged_state, first_owner_key)
            take_state_as_member(lamp, first_group, forged_state, first_owner_key, lamp_session)
        """
        + update_key_on_the_host("hub", "first_group", "second_group", "next_hub_session")
        + approve_state("hub", "second_group", "third_state", "next_hub_session")
        + "take_state_as_member(lamp, first_group, third_state, second_owner_key, next_lamp_session)",
        then="was_held_state(lamp, forged_state) & held_state(lamp, third_state)"
        " & ~owner_approved_state(forged_state) & ~attacker_knows_owner_key(second_owner_key)",
    ),
    Run(
        name="lost_owner_key_is_replaced_by_the_next_update",
        address="goal 10: an owner key lost before the first group state of its epoch is replaced by one"
        " more owner key update",
        steps=ADMIT_LAMP
        + update_key_on_the_host("hub", "first_group", "second_group", "next_hub_session")
        + confirm_key("hub", "second_group")
        + update_key_on_the_host("hub", "second_group", "third_group", "third_hub_session")
        + approve_state("hub", "third_group", "third_state", "third_hub_session"),
        then="role(hub) = host & held_state(hub, third_state) & holds_owner_key(hub, third_owner_key)"
        " & owner_confirmed(second_group, second_owner_key)",
    ),
    Run(
        name="stolen_new_host_is_replaced_from_the_older_copy",
        address="goal 10: a device with the older copy makes the same owner key update and the next one,"
        " and a group member passes both",
        steps=ADMIT_LAMP
        + """
            take_copy_as_new_device(spare_hub, first_group, second_state, first_owner_key,
                                    first_group, first_group)
        """
        + become_host("spare_hub", "third_state", "spare_hub_session")
        + """
            attacker_compromises_device(spare_hub)
            attacker_steals_owner_key(second_group, second_owner_key)
            take_copy_as_new_device(last_hub, first_group, second_state, first_owner_key,
                                    first_group, first_group)
        """
        + approve_update("last_hub", "first_group", "second_group")
        + "take_approved_update_without_state(last_hub, first_group, second_group)"
        + approve_update("last_hub", "second_group", "third_group")
        + "take_approved_update_without_state(last_hub, second_group, third_group)"
        + approve_state("last_hub", "third_group", "fourth_state", "last_hub_session")
        + "take_state_as_member(lamp, first_group, fourth_state, third_owner_key, next_lamp_session)",
        then="role(last_hub) = host & held_state(lamp, fourth_state) & was_held_group(lamp, second_group)"
        " & updated_on(spare_hub, first_group, second_group)"
        " & updated_on(last_hub, first_group, second_group)",
    ),
    Run(
        name="group_is_closed",
        address="goal 10: the closure stops a group member, the host goes on to tell the others",
        steps=ADMIT_LAMP
        + """
            sign_group_closure(hub, first_group, first_group)
            take_closure(lamp, first_group)
            take_closure(hub, first_group)
            start_session(hub, next_hub_session)
        """,
        then="was_stopped(lamp) & role(hub) = host_after_closure & current_session(hub, next_hub_session)",
    ),
    Run(
        name="absent_member_passes_two_epochs",
        address="goal 10: a group member passes through the epochs it missed",
        steps=ADMIT_LAMP
        + update_key_on_the_host("hub", "first_group", "second_group", "second_hub_session")
        + update_key_on_the_host("hub", "second_group", "third_group", "third_hub_session")
        + approve_state("hub", "third_group", "third_state", "third_hub_session")
        + "take_state_as_member(lamp, first_group, third_state, third_owner_key, next_lamp_session)",
        then="held_group(lamp, third_group) & was_held_group(lamp, second_group)"
        " & current_session(lamp, next_lamp_session)",
    ),
    Run(
        name="copied_key_is_revoked",
        address="goal 8: the host revokes a copied key, and the device with that key stops",
        steps=ADMIT_LAMP
        + """
            announce_session(lamp, lamp_session)
            attacker_compromises_device(lamp)
            attacker_begins_session(copied_session)
            attacker_announces(copied_session, first_group)
            take_evidence(hub, second_state, lamp, lamp_session, first_group,
                          copied_session, first_group)
            issue_certificate(hub, second_state, revoking_certificate)
            take_evidence_about_itself(lamp, lamp_session, first_group, copied_session, first_group)
        """,
        then="certificate_revokes(revoking_certificate, lamp) & was_stopped(lamp)",
    ),
    Run(
        name="lagging_member_waits_for_updates",
        address="goal 10: a group member waits for the updates that the host no longer keeps",
        steps=LAMP_WAITS,
        then="waits_for_updates(lamp) & role(lamp) = group_member"
        " & current_session(lamp, lamp_session) & role(hub) = host",
    ),
    Run(
        name="waiting_member_takes_the_updates_from_another",
        address="goal 10: the missing update from anyone brings a waiting group member on",
        steps=LAMP_WAITS
        + approve_state("hub", "second_group", "third_state", "next_hub_session")
        + """
            take_owner_key_update(lamp, first_group, second_group, next_lamp_session)
            take_state_as_member(lamp, second_group, third_state, second_owner_key, next_lamp_session)
        """,
        then="held_state(lamp, third_state) & held_group(lamp, second_group)"
        " & role(lamp) = group_member & ~waits_for_updates(lamp)"
        " & took_update_unavailable(hub_to_lamp_key, first_sequence_number)",
    ),
    Run(
        name="compromised_host_makes_a_member_wait",
        address="goal 10: a compromised host that says it lacks the updates only delays a group member",
        steps=ADMIT_LAMP
        + CAPTURE_HUB
        + """
            attacker_seals_update_unavailable(hub_to_lamp_key, first_sequence_number)
            take_update_unavailable(lamp, lamp_session, second_state, hub_session, first_group,
                                    hub_to_lamp_key, first_sequence_number)
        """,
        then="waits_for_updates(lamp) & role(lamp) = group_member"
        " & current_session(lamp, lamp_session)"
        " & ~made_update_unavailable(hub_to_lamp_key, first_sequence_number)",
    ),
    Run(
        name="compromised_host_sends_as_the_host",
        address="goal 8: the attacker suspends and sends with the keys of the host",
        steps=ADMIT_LAMP
        + CAPTURE_HUB
        + """
            attacker_signs_certificate(forged_certificate)
            attacker_seals_certificate(hub_session, lamp_session, first_group, forged_certificate)
            take_certificate(lamp, lamp_session, second_state, hub_session, first_group,
                             forged_certificate)
            attacker_seals_setup(hub_session, lamp_session, first_group, second_state_number,
                                 forged_transfer, last_packet)
            take_setup(lamp, lamp_session, second_state, hub_session, forged_transfer,
                       last_packet, own_limit)
            attacker_seals_data(hub_session, lamp_session, first_group, second_state_number,
                                forged_transfer, last_packet, end_of_transfer)
            take_data(lamp, lamp_session, second_state, hub_session, forged_transfer,
                      last_packet, end_of_transfer)
        """,
        then="certificate_suspends(forged_certificate, lamp)"
        " & ~issued_certificate(hub, forged_certificate)"
        " & accepted_data(lamp_session, hub_session, second_state, forged_transfer, last_packet,"
        " end_of_transfer)",
    ),
    Run(
        name="removed_link_leaves_the_boot_count",
        address="axiom 5: a device remembers the boot count of a sender whose link was taken away",
        steps=TAKE_LINK_AWAY,
        then="~pipe(lamp, switch_session, first_group) & ~peer_session(lamp, switch_session)"
        " & remembers_boot_count(lamp, switch)"
        " & highest_boot_count(lamp, switch) = session_boot_count(switch_session)",
    ),
    Run(
        name="link_is_given_back",
        address="goal 3: once the link is back, both have begun new sessions and have a pipe again",
        steps=TAKE_LINK_AWAY
        + take_next_state_on_all("third_state", "fourth_state", new="next_")
        + link("next_switch_session", "next_lamp_session", "fourth_state", again="new_"),
        then="~may_send(third_state, lamp, switch) & ~may_send(third_state, switch, lamp)"
        " & pipe(lamp, next_switch_session, first_group) & opens_with(lamp, new_switch_to_lamp_key)"
        " & ~opens_with(lamp, switch_to_lamp_key)",
    ),
    Run(
        name="pipe_goes_on_in_the_next_state",
        address="goal 3: a pipe outlives a group state that still links the two, once each has the line",
        steps=ADMIT_LAMP_AND_SWITCH
        + link("switch_session", "lamp_session", "second_state")
        + take_next_state_on_all("second_state", "third_state")
        + """
            take_line(lamp, third_state, switch_session)
            send_line(lamp, switch_session, first_group, lamp_to_switch_key, first_sequence_number)
            open_first_packet(switch, lamp_to_switch_key, first_sequence_number)
        """,
        then="held_state(switch, third_state) & exchanges_packets(lamp, switch_session, first_group)"
        " & ~keeps_answer(switch, lamp_session, first_group)"
        " & keeps_answer(lamp, switch_session, first_group)",
    ),
    Run(
        name="discarded_answer_comes_again_with_the_next_state",
        address="goal 3: an answer that came beside an earlier line is sent again by the device that"
        " takes the group state later",
        steps=LAMP_GOES_FIRST
        + """
            hold_pipe(lamp, lamp_session, switch_session, first_group, lamp_encapsulation_for_switch,
                      switch_encapsulation_for_lamp, lamp_to_switch_key, switch_to_lamp_key)
            finish_answer(lamp, lamp_session, third_state, switch_session, first_group)
        """,
        then=keys_are_due_in("third_state") + " & " + COMMON_KEYS,
    ),
    Run(
        name="discarded_answer_comes_again_for_an_announcement",
        address="goal 3: an answer that came beside a later line is sent again when the other device"
        " announces its session in that group state",
        steps=SWITCH_GOES_FIRST
        + """
            take_session(lamp, third_state, switch_session, first_group)
            address_session(lamp, lamp_session, switch_session, first_group,
                            lamp_encapsulation_for_switch)
            hold_pipe(lamp, lamp_session, switch_session, first_group, lamp_encapsulation_for_switch,
                      switch_encapsulation_for_lamp, lamp_to_switch_key, switch_to_lamp_key)
            finish_answer(lamp, lamp_session, third_state, switch_session, first_group)
            hold_pipe(switch, switch_session, lamp_session, first_group,
                      switch_encapsulation_for_lamp, lamp_encapsulation_for_switch,
                      switch_to_lamp_key, lamp_to_switch_key)
            finish_answer(switch, switch_session, third_state, lamp_session, first_group)
        """,
        then=keys_are_due_in("third_state") + " & " + COMMON_KEYS,
    ),
    Run(
        name="pipe_that_one_end_lost_comes_back",
        address="goal 3: a link is taken away and given back, only one end has seen it, and the new"
        " session of that end gives both new keys",
        steps=LINK_COMES_BACK
        + link("switch_session", "next_lamp_session", "fourth_state", again="new_")
        + """
            finish_announcement(switch, switch_session, fourth_state, next_lamp_session, first_group)
            finish_answer(switch, switch_session, fourth_state, next_lamp_session, first_group)
            finish_answer(lamp, next_lamp_session, fourth_state, switch_session, first_group)
        """,
        then="pipe(switch, next_lamp_session, first_group) & pipe(lamp, switch_session, first_group)"
        " & seals_with(lamp, new_lamp_to_switch_key) & opens_with(switch, new_lamp_to_switch_key)"
        " & seals_with(switch, new_switch_to_lamp_key) & opens_with(lamp, new_switch_to_lamp_key)"
        " & ~answer_on_the_way(switch_session, next_lamp_session, first_group)"
        " & ~answer_on_the_way(next_lamp_session, switch_session, first_group)",
    ),
    Run(
        name="new_host_answers_again_in_a_later_state",
        address="goal 3: a new host that has gone on to its second group state answers a group member"
        " again that has just taken the first one",
        steps=ADMIT_LAMP_AND_SWITCH
        + """
            take_copy_as_member(switch, first_group, first_group, second_state, first_owner_key,
                                first_group, first_group, switch_session)
        """
        + become_host("switch", "third_state", "next_switch_session")
        + """
            take_owner_key_update(lamp, first_group, second_group, next_lamp_session)
            announce_session(lamp, next_lamp_session)
            take_session(switch, third_state, next_lamp_session, second_group)
            address_session(switch, next_switch_session, next_lamp_session, second_group,
                            switch_encapsulation_for_lamp)
            finish_announcement(switch, next_switch_session, third_state, next_lamp_session,
                                second_group)
        """
        + approve_state("switch", "second_group", "fourth_state", "next_switch_session", after="third_state")
        + """
            discard_answer(lamp, next_lamp_session, second_state, next_switch_session)
            take_state_as_member(lamp, second_group, third_state, second_owner_key, next_lamp_session)
            announce_session(lamp, next_lamp_session)
            finish_announcement(switch, next_switch_session, fourth_state, next_lamp_session,
                                second_group)
            take_session(lamp, third_state, next_switch_session, second_group)
            address_session(lamp, next_lamp_session, next_switch_session, second_group,
                            lamp_encapsulation_for_switch)
            hold_pipe(lamp, next_lamp_session, next_switch_session, second_group,
                      lamp_encapsulation_for_switch, switch_encapsulation_for_lamp,
                      lamp_to_switch_key, switch_to_lamp_key)
            finish_answer(lamp, next_lamp_session, third_state, next_switch_session, second_group)
        """,
        then="role(switch) = host & held_state(switch, fourth_state) & held_state(lamp, third_state)"
        " & pipe(lamp, next_switch_session, second_group)",
    ),
    Run(
        name="restarted_receiver_takes_an_earlier_session",
        address="Assumption 7: what a receiver remembers of a sender lasts as long as its own session",
        steps=ADMIT_LAMP
        + """
            announce_session(hub, hub_session)
            take_session(lamp, second_state, hub_session, first_group)
            start_session(hub, next_hub_session)
            announce_session(hub, next_hub_session)
            take_session(lamp, second_state, next_hub_session, first_group)
            start_session(lamp, next_lamp_session)
            take_session(lamp, second_state, hub_session, first_group)
        """,
        then="peer_session(lamp, hub_session) & took_session(lamp_session, next_hub_session)"
        " & session_boot_count(hub_session) < session_boot_count(next_hub_session)",
    ),
    Run(
        name="device_restarts_before_it_announces",
        address="Assumption 5: a boot count that was stored and not announced is passed over",
        steps=CREATE_GROUP
        + """
            start_session(hub, unannounced_session)
            start_session(hub, next_hub_session)
            announce_session(hub, next_hub_session)
        """,
        then="~announced(unannounced_session, first_group) & announced(next_hub_session, first_group)"
        " & session_boot_count(unannounced_session) < session_boot_count(next_hub_session)",
    ),
    Run(
        name="next_update_unavailable_packet_is_taken",
        address="axiom 6: a second packet of a kind without a number of its own is taken as well",
        steps=LAMP_WAITS
        + """
            send_update_unavailable(hub, next_hub_session, lamp_session, first_group,
                                    hub_to_lamp_key, second_sequence_number)
            take_update_unavailable(lamp, lamp_session, second_state, next_hub_session,
                                    first_group, hub_to_lamp_key, second_sequence_number)
        """,
        then="took_update_unavailable(hub_to_lamp_key, first_sequence_number)"
        " & took_update_unavailable(hub_to_lamp_key, second_sequence_number)"
        " & first_sequence_number < second_sequence_number",
    ),
    Run(
        name="host_transfer_ends",
        address="goal 4: a transfer from the host, one packet of it sent again, arrives whole and is forgotten",
        steps=ADMIT_LAMP
        + "issue_certificate(hub, second_state, second_certificate)"
        + link("hub_session", "lamp_session", "second_state")
        + """
            open_transfer(hub, hub_session, second_state, lamp_session, transfer, last_packet,
                          hub_to_lamp_key, first_sequence_number)
            take_setup(lamp, lamp_session, second_state, hub_session, transfer, last_packet,
                       own_limit)
            send_data(hub, hub_session, second_state, lamp_session, transfer, last_packet,
                      first_packet, more_packets, hub_to_lamp_key, second_sequence_number)
            send_data(hub, hub_session, second_state, lamp_session, transfer, last_packet,
                      first_packet, more_packets, hub_to_lamp_key, third_sequence_number)
            take_data(lamp, lamp_session, second_state, hub_session, transfer, first_packet,
                      more_packets)
            forget_packets(lamp, hub_session, transfer, first_packet)
            send_data(hub, hub_session, second_state, lamp_session, transfer, last_packet,
                      last_packet, end_of_transfer, hub_to_lamp_key, fourth_sequence_number)
            take_data(lamp, lamp_session, second_state, hub_session, transfer, last_packet,
                      end_of_transfer)
            forget_transfers(lamp, hub_session, transfer)
            cancel_transfer(hub, lamp_session, transfer)
        """,
        then="accepted_data(lamp_session, hub_session, second_state, transfer, last_packet,"
        " end_of_transfer) & first_packet < last_packet"
        " & transfer_number_refused(lamp, hub_session, transfer)",
    ),
    Run(
        name="finished_transfer_makes_room",
        address="goal 4: an open transfer goes on below the threshold, and a new one is taken above it",
        steps=ADMIT_LAMP
        + "issue_certificate(hub, second_state, second_certificate)"
        + link("hub_session", "lamp_session", "second_state")
        + """
            open_transfer(hub, hub_session, second_state, lamp_session, long_transfer, last_packet,
                          hub_to_lamp_key, first_sequence_number)
            open_transfer(hub, hub_session, second_state, lamp_session, short_transfer, last_packet,
                          hub_to_lamp_key, second_sequence_number)
            take_setup(lamp, lamp_session, second_state, hub_session, long_transfer, last_packet,
                       own_limit)
            take_setup(lamp, lamp_session, second_state, hub_session, short_transfer, last_packet,
                       own_limit)
            send_data(hub, hub_session, second_state, lamp_session, short_transfer, last_packet,
                      last_packet, end_of_transfer, hub_to_lamp_key, third_sequence_number)
            take_data(lamp, lamp_session, second_state, hub_session, short_transfer, last_packet,
                      end_of_transfer)
            forget_finished_transfer(lamp, hub_session, short_transfer, last_packet)
            send_data(hub, hub_session, second_state, lamp_session, long_transfer, last_packet,
                      first_packet, more_packets, hub_to_lamp_key, fourth_sequence_number)
            take_data(lamp, lamp_session, second_state, hub_session, long_transfer, first_packet,
                      more_packets)
            open_transfer(hub, hub_session, second_state, lamp_session, new_transfer, last_packet,
                          hub_to_lamp_key, fifth_sequence_number)
            take_setup(lamp, lamp_session, second_state, hub_session, new_transfer, last_packet,
                       own_limit)
        """,
        then="transfer_number_refused(lamp, hub_session, long_transfer)"
        " & packet_taken(lamp, hub_session, long_transfer, first_packet)"
        " & transfer_taken(lamp, hub_session, new_transfer)"
        " & ~transfer_taken(lamp, hub_session, short_transfer)",
    ),
    Run(
        name="suspension_is_lifted",
        address="goal 9: a group member is suspended, then opens a transfer again",
        steps=ADMIT_LAMP
        + "issue_certificate(hub, second_state, second_certificate)"
        + link("hub_session", "lamp_session", "second_state")
        + """
            issue_certificate(hub, second_state, suspending_certificate)
            send_certificate(hub, hub_session, lamp_session, first_group, suspending_certificate,
                             hub_to_lamp_key, first_sequence_number)
            take_certificate(lamp, lamp_session, second_state, hub_session, first_group,
                             suspending_certificate)
            issue_certificate(hub, second_state, lifting_certificate)
            send_certificate(hub, hub_session, lamp_session, first_group, lifting_certificate,
                             hub_to_lamp_key, second_sequence_number)
            take_certificate(lamp, lamp_session, second_state, hub_session, first_group,
                             lifting_certificate)
            open_transfer(lamp, lamp_session, second_state, hub_session, transfer, last_packet,
                          lamp_to_hub_key, first_sequence_number)
        """,
        then="certificate_suspends(suspending_certificate, lamp)"
        " & was_accepted_certificate(lamp, suspending_certificate)"
        " & transfer_opened(lamp, hub_session, transfer, last_packet)",
    ),
    Run(
        name="members_exchange_a_transfer",
        address="goal 3: a transfer goes from one group member to another, not through the host",
        steps=ADMIT_LAMP_AND_SWITCH
        + "issue_certificate(hub, second_state, second_certificate)"
        + link("hub_session", "lamp_session", "second_state")
        + link("hub_session", "switch_session", "second_state")
        + link("switch_session", "lamp_session", "second_state")
        + """
            send_certificate(hub, hub_session, lamp_session, first_group, second_certificate,
                             hub_to_lamp_key, first_sequence_number)
            take_certificate(lamp, lamp_session, second_state, hub_session, first_group,
                             second_certificate)
            send_certificate(hub, hub_session, switch_session, first_group, second_certificate,
                             hub_to_switch_key, first_sequence_number)
            take_certificate(switch, switch_session, second_state, hub_session, first_group,
                             second_certificate)
            open_transfer(switch, switch_session, second_state, lamp_session, transfer, last_packet,
                          switch_to_lamp_key, first_sequence_number)
            take_setup(lamp, lamp_session, second_state, switch_session, transfer, last_packet,
                       own_limit)
            send_data(switch, switch_session, second_state, lamp_session, transfer, last_packet,
                      last_packet, end_of_transfer, switch_to_lamp_key, second_sequence_number)
            take_data(lamp, lamp_session, second_state, switch_session, transfer, last_packet,
                      end_of_transfer)
        """,
        then="accepted_data(lamp_session, switch_session, second_state, transfer, last_packet,"
        " end_of_transfer) & role(switch) = group_member & role(lamp) = group_member",
    ),
)

KEYS_ARE_DUE = "goal 3: two devices that are to exchange packets have common keys once all is delivered"

LOSSES = (
    Loss(
        run=Run(
            name="answer_is_lost_to_the_next_state",
            address=KEYS_ARE_DUE,
            steps=LAMP_GOES_FIRST,
            then=keys_are_due_in("third_state")
            + " & pipe(switch, lamp_session, first_group) & ~pipe(lamp, switch_session, first_group)",
        ),
        left_out="the answers sent again with a later group state",
        part="action go_on_in_the_new_state(",
        rule="""
        | current_session(d, M) & keeps_answer(d, N, G) & session_device(N) ~= state_host(s)""",
        without="",
    ),
    Loss(
        run=Run(
            name="answer_is_lost_before_the_announcement",
            address=KEYS_ARE_DUE,
            steps=SWITCH_GOES_FIRST,
            then=keys_are_due_in("third_state")
            + " & ~pipe(switch, lamp_session, first_group) & ~pipe(lamp, switch_session, first_group)",
        ),
        left_out="the answer sent again for an announcement of the same session",
        part="action finish_announcement(",
        rule=" | keeps_answer(d, n, g)",
        without="",
    ),
    Loss(
        run=Run(
            name="one_end_alone_keeps_the_pipe",
            address=KEYS_ARE_DUE,
            steps=LINK_COMES_BACK + LAMP_ANSWERS_AGAIN,
            then=keys_are_due_in("fourth_state")
            + " & pipe(switch, lamp_session, first_group) & ~pipe(lamp, switch_session, first_group)",
        ),
        left_out="the new session after a link was taken away",
        part="action take_state_as_member(",
        rule="if exists X. unlinked_from(d, X) {",
        without="if false {",
    ),
    Loss(
        run=Run(
            name="two_ends_have_different_keys",
            address=KEYS_ARE_DUE,
            steps=LINK_COMES_BACK_BEFORE_THE_KEYS
            + LAMP_ANSWERS_AGAIN
            + """
                hold_pipe(lamp, lamp_session, switch_session, first_group,
                          new_lamp_encapsulation_for_switch, switch_encapsulation_for_lamp,
                          new_lamp_to_switch_key, new_switch_to_lamp_key)
                finish_answer(lamp, lamp_session, fourth_state, switch_session, first_group)
            """,
            then=keys_are_due_in("fourth_state")
            + " & seals_with(lamp, new_lamp_to_switch_key) & ~opens_with(switch, new_lamp_to_switch_key)"
            " & pipe(switch, lamp_session, first_group)",
        ),
        left_out="the new session if the pipe had no keys yet",
        part="action take_line_without_permission(",
        rule="answered(d, X) & X = session_device(n)",
        without="(exists G. pipe(d, n, G)) & X = session_device(n)",
    ),
)


def calls_of(steps: str) -> list[tuple[str, list[str]]]:
    """Gives the steps of a run in their order, each with its arguments."""
    return [(step, [argument.strip() for argument in arguments.split(",")]) for step, arguments in CALL.findall(steps)]


def parameter_types(model: str) -> dict[str, list[str]]:
    return {
        step: [parameter.split(":")[1].strip() for parameter in parameters.split(",")]
        for step, parameters in PARAMETERS.findall(model)
    }


def names_of_run(run: Run, model: str) -> dict[str, str]:
    """Gives the type of each name in the steps, except for the names that the model declares."""
    types = parameter_types(model)
    names: dict[str, str] = {}
    for step, arguments in calls_of(run.steps):
        if len(arguments) != len(types.get(step, [])):
            raise ModelError(f"{run.name}: the model has no step {step} with these arguments")
        for name, kind in zip(arguments, types[step], strict=True):
            if names.setdefault(name, kind) != kind:
                raise ModelError(f"{run.name}: {name} is of two types")
    known = {"first_group", "more_packets", "end_of_transfer"}
    return {name: kind for name, kind in names.items() if name not in known}


def variant_of(model: str, run: Run, length: int | None = None) -> str:
    """Gives the model with the run, or its first steps, after the start and without properties."""
    text, mark, _ = model.partition(PROPERTIES_BEGIN)
    if not mark:
        raise ModelError(f"the model does not have the line: {PROPERTIES_BEGIN}")
    text = re.sub(r"\brequire\b", "assume", ASSERTION.sub("", text))
    names = names_of_run(run, model)
    lines = ["", ""]
    lines += [f"individual {name} : {kind}" for name, kind in names.items()]
    lines += ["after init {"]
    for kind in DISTINCT_TYPES:
        same = [name for name, its_kind in names.items() if its_kind == kind]
        if kind == "group":
            same.append("first_group")
        lines += [f"    assume {one} ~= {other};" for one, other in combinations(same, 2)]
    calls = calls_of(run.steps)
    lines += [f"    call {step}({', '.join(names)});" for step, names in calls[:length]]
    lines += [f"    assume {run.then if length is None else 'true'}", "}"]
    lines += [f"invariant [{RUN_END}] false", ""]
    return text + "\n".join(lines)


def is_possible(variant: str, name: str, folder: Path) -> bool:
    result = run_ivy(variant, name, folder).get((START, RUN_END))
    if result is None:
        raise ModelError(f"the tool gives no result for {name}")
    return result == "FAIL"


def say_what_stops(model: str, run: Run, folder: Path) -> None:
    """Finds the first step that cannot follow the ones before it, and the guards that stop it."""
    calls = calls_of(run.steps)
    for length, (step, _) in enumerate(calls, start=1):
        if is_possible(variant_of(model, run, length), f"{run.name}_{length}", folder):
            continue
        print(f"  {run.name} stops at its step {length}, {step}", flush=True)
        begin, end = part_of(model, f"action {step}(")
        for guard in GUARD.findall(model[begin:end]):
            without = model[:begin] + model[begin:end].replace(guard, "") + model[end:]
            if is_possible(variant_of(without, run, length), f"{run.name}_guard", folder):
                print(f"  it goes on without: {' '.join(guard.split())}", flush=True)
        return
    print(f"  {run.name}: every step is possible, the last condition is not", flush=True)


def check_table_of_runs(model: str) -> None:
    """Every step of the model is in a run, and every run says what sentence of the goals it is."""
    in_runs = {step for run in RUNS for step, _ in calls_of(run.steps)}
    if missed := set(EXPORTED_STEP.findall(model)) ^ in_runs:
        raise ModelError(f"not in the model or in no run: {', '.join(sorted(missed))}")
    runs = [*RUNS, *(loss.run for loss in LOSSES)]
    if without := [run.name for run in runs if not RUN_ADDRESS.match(run.address)]:
        raise ModelError(f"no place in the goals: {', '.join(without)}")


def check_runs(model: str, jobs: int, folder: Path, report: Report) -> None:
    check_table_of_runs(model)

    def result_of(run: Run) -> tuple[bool, float]:
        begin = time.monotonic()
        possible = is_possible(variant_of(model, run), run.name, folder)
        return possible, time.monotonic() - begin

    def size_of(run: Run) -> int:
        return len(calls_of(run.steps))

    for run, (possible, seconds) in run_together(jobs, result_of, RUNS, size_of):
        report.add(
            f"run {run.name}, {size_of(run)} steps, {seconds:.0f} s",
            run.address,
            "possible" if possible else "impossible",
            "possible",
        )
        if not possible:
            say_what_stops(model, run, folder)


def check_losses(model: str, jobs: int, folder: Path, report: Report) -> None:
    """Without a rule the property does not hold: the run reaches a state that breaks it."""

    def result_of(loss: Loss) -> bool:
        broken = without_rule(model, loss.part, loss.rule, loss.without)
        return is_possible(variant_of(broken, loss.run), loss.run.name, folder)

    for loss, possible in run_together(jobs, result_of, LOSSES):
        report.add(
            f"loss {loss.run.name}, {len(calls_of(loss.run.steps))} steps",
            loss.run.address,
            "possible" if possible else "impossible",
            "possible",
            when=f"the model leaves out {loss.left_out}",
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", maxsplit=1)[0])
    parser.add_argument("--model", type=Path, default=MODEL)
    parser.add_argument("--jobs", type=int, default=default_jobs(), help="runs at a time")
    parser.add_argument("--keep", type=Path, help="keep the variants and the output here")
    arguments = parser.parse_args()
    model = arguments.model.read_text(encoding="utf-8")
    report = Report()
    with tempfile.TemporaryDirectory() as temporary:
        folder = arguments.keep or Path(temporary)
        folder.mkdir(parents=True, exist_ok=True)
        for part, check in (("reachability", check_runs), ("losses", check_losses)):
            time_part(report, part, partial(check, model, arguments.jobs, folder, report))
    return report.end("runs")


if __name__ == "__main__":
    sys.exit(main())

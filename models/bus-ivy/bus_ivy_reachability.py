#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Shows that what the properties of bus.ivy speak about does happen, from the start of the model.

A run is a list of steps from the creation of the group on. Its guards are assumed one after
another, and the condition `false` is asked for at the end: the tool refuses it exactly when the
whole run is possible, and its counterexample is such a run. The assertions inside the steps are
left out: the proof is about them. Every step of the model is in at least one run.

Prints one PASS or FAIL line for each run, PASS meaning that the run is possible, and at the end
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
)

RUN_END = "run_ends"
GUARD = re.compile(r"^    require (?:[^;]|\n)*?;\n", re.MULTILINE)
ASSERTION = re.compile(r"^    assert (?:[^;]|\n)*?;\n", re.MULTILINE)
PARAMETERS = re.compile(r"^action (\w+)\(([^)]*)\)", re.MULTILINE)
CALL = re.compile(r"(\w+)\(([^)]*)\)")
# Two names of one of these types name two different things in a run.
DISTINCT_TYPES = ("device", "group", "group_state", "certificate", "session")


@dataclass(frozen=True)
class Run:
    """Steps in their order, and what is true after them."""

    name: str
    address: str
    steps: str
    then: str


def approve_state(host: str, group: str, state: str, session: str, after: str = "") -> str:
    """The group owner approves a group state on a device, which takes it once the copy is saved."""
    approval = (
        f"approve_next_state({host}, {group}, {after}, {state})"
        if after
        else f"approve_first_state({host}, {group}, {state})"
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


def link(one: str, other: str, state: str, group: str = "first_group") -> str:
    """Two devices hold a pipe between the sessions named after them."""
    return f"""
        take_session({one}, {state}, {other}_session, {group})
        take_session({other}, {state}, {one}_session, {group})
        address_session({one}, {one}_session, {other}_session, {group})
        address_session({other}, {other}_session, {one}_session, {group})
        hold_pipe({one}, {one}_session, {other}_session, {group})
        hold_pipe({other}, {other}_session, {one}_session, {group})
    """


CREATE_GROUP = "create_group(hub)" + approve_state("hub", "first_group", "first_state", "hub_session")

BOOTSTRAP_LAMP = CREATE_GROUP + "bootstrap_device(hub, lamp, first_state, lamp_session)"

ADMIT_LAMP = (
    BOOTSTRAP_LAMP
    + approve_state("hub", "first_group", "second_state", "hub_session", after="first_state")
    + "take_state_as_member(lamp, first_group, second_state, lamp_session)"
)

# A group member takes the copy with the group state it holds.
LAMP_TAKES_COPY = """
    take_copy_as_member(lamp, first_group, first_group, second_state, first_group, first_group,
                        lamp_session)
"""

# The host has moved to the second epoch and no longer keeps the update that leads there.
LAMP_WAITS = (
    ADMIT_LAMP
    + update_key_on_the_host("hub", "first_group", "second_group", "next_hub_session")
    + "drop_owner_key_updates(hub, oldest_kept_epoch)"
    + link("next_hub", "lamp", "second_state").replace("(next_hub,", "(hub,")
    + """
        send_update_unavailable(hub, next_hub_session, lamp_session, first_group)
        take_update_unavailable(lamp, lamp_session, second_state, next_hub_session, first_group)
    """
)

# The attacker has the keys of the hub and a pipe with the lamp under them.
CAPTURE_HUB = """
    attacker_compromises_device(hub)
    attacker_addresses(hub_session, lamp_session, first_group)
    take_session(lamp, second_state, hub_session, first_group)
    address_session(lamp, lamp_session, hub_session, first_group)
    hold_pipe(lamp, lamp_session, hub_session, first_group)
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
            attacker_bootstraps_device(lamp, first_state, lamp_session)
        """,
        then="role(lamp) = bootstrapped & ~bootstrapped_by_host(hub, lamp)",
    ),
    Run(
        name="lost_host_is_replaced_by_a_new_device",
        address="goal 10: a new device becomes the host from a copy, the former host is removed",
        steps=CREATE_GROUP
        + "take_copy_as_new_device(spare_hub, first_group, first_state, first_group, first_group)"
        + become_host("spare_hub", "recovery_state", "spare_hub_session")
        + """
            issue_certificate(spare_hub, recovery_state, recovery_certificate)
            take_removal(hub, first_group, recovery_state)
        """,
        then="role(spare_hub) = host & ready(spare_hub) & was_stopped(hub)",
    ),
    Run(
        name="host_is_replaced_by_a_bootstrapped_device",
        address="goal 10: a bootstrapped device becomes the host, which learns it from a group state",
        steps=BOOTSTRAP_LAMP
        + """
            take_copy_as_member(lamp, first_group, first_group, first_state, first_group,
                                first_group, lamp_session)
            sign_group_closure(lamp, first_group, first_group)
        """
        + become_host("lamp", "second_state", "next_lamp_session")
        + "take_state_as_member(hub, first_group, second_state, next_hub_session)",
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
            take_state_as_member(hub, second_group, third_state, next_hub_session)
        """
        + link("next_hub", "next_lamp", "third_state", "second_group")
        .replace("(next_hub,", "(hub,")
        .replace("(next_lamp,", "(lamp,")
        + """
            send_certificate(lamp, next_lamp_session, next_hub_session, second_group,
                             third_certificate)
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
            take_copy_as_member(lamp, first_group, second_group, second_state, first_group,
                                second_group, next_lamp_session)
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
            take_state_as_member(hub, second_group, third_state, next_hub_session)
        """,
        then="role(lamp) = host & updated_on(hub, first_group, second_group)"
        " & updated_on(lamp, first_group, second_group) & role(hub) = group_member",
    ),
    Run(
        name="thief_takes_the_role_of_the_host",
        address="Residual risk: a stolen key of the epoch replaces a host that has no state of it yet",
        steps=ADMIT_LAMP
        + update_key_on_the_host("hub", "first_group", "second_group", "next_hub_session")
        + """
            approve_first_state(hub, second_group, third_state)
            attacker_steals_owner_key(second_group)
            attacker_approves_state(forged_state)
            take_state_as_member(hub, second_group, forged_state, next_hub_session)
        """,
        then="role(hub) = group_member & held_state(hub, forged_state) & ~approved_state(hub, third_state)",
    ),
    Run(
        name="thief_removes_the_host",
        address="Residual risk: a stolen key of the epoch removes a host that has no state of it yet",
        steps=ADMIT_LAMP
        + update_key_on_the_host("hub", "first_group", "second_group", "next_hub_session")
        + """
            attacker_steals_owner_key(second_group)
            attacker_approves_state(forged_state)
            take_removal(hub, second_group, forged_state)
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
            take_state_as_member(hub, second_group, third_state, next_hub_session)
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
        steps=BOOTSTRAP_LAMP + link("hub", "lamp", "first_state"),
        then="pipe(hub, lamp_session, first_group) & ~state_names(first_state, lamp)",
    ),
    Run(
        name="owner_key_thief_approves_a_state",
        address="Residual risk: a stolen owner key approves group states of its epoch",
        steps=ADMIT_LAMP
        + """
            attacker_steals_owner_key(first_group)
            attacker_approves_state(forged_state)
            take_state_as_member(lamp, first_group, forged_state, lamp_session)
        """,
        then="held_state(lamp, forged_state) & ~owner_approved_state(forged_state) & state_host(forged_state) = hub",
    ),
    Run(
        name="thief_names_a_host_to_a_member_new_in_the_epoch",
        address="Residual risk: a member that holds no group state of the epoch takes any host",
        steps=ADMIT_LAMP
        + update_key_on_the_host("hub", "first_group", "second_group", "next_hub_session")
        + """
            attacker_steals_owner_key(second_group)
            attacker_approves_state(forged_state)
            take_owner_key_update(lamp, first_group, second_group, next_lamp_session)
            take_state_as_member(lamp, second_group, forged_state, next_lamp_session)
        """,
        then="held_state(lamp, forged_state) & state_host(forged_state) ~= hub & role(hub) = host",
    ),
    Run(
        name="thief_leads_a_lagging_member_away",
        address="Residual risk: a stolen key of an epoch leads a group member into another branch",
        steps=ADMIT_LAMP
        + update_key_on_the_host("hub", "first_group", "second_group", "next_hub_session")
        + """
            attacker_steals_owner_key(second_group)
            attacker_updates_key(first_group, forged_group)
            attacker_proves_next_owner_key(forged_group)
            take_owner_key_update(lamp, first_group, forged_group, next_lamp_session)
            attacker_approves_closure(forged_group)
            take_closure(lamp, forged_group)
        """,
        then="was_stopped(lamp) & ~owner_made_group(forged_group)",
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
        + "take_state_as_member(lamp, first_group, third_state, next_lamp_session)",
        then="held_group(lamp, third_group) & was_held_group(lamp, second_group)"
        " & current_session(lamp, next_lamp_session)",
    ),
    Run(
        name="copied_key_is_revoked",
        address="goal 8: the host revokes a copied key, and the device with that key stops",
        steps=ADMIT_LAMP
        + """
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
            take_state_as_member(lamp, second_group, third_state, next_lamp_session)
        """,
        then="held_state(lamp, third_state) & held_group(lamp, second_group)"
        " & role(lamp) = group_member & ~waits_for_updates(lamp)"
        " & took_update_unavailable(lamp_session, next_hub_session, first_group)",
    ),
    Run(
        name="compromised_host_makes_a_member_wait",
        address="goal 10: a compromised host that says it lacks the updates only delays a group member",
        steps=ADMIT_LAMP
        + CAPTURE_HUB
        + """
            attacker_seals_update_unavailable(hub_session, lamp_session, first_group)
            take_update_unavailable(lamp, lamp_session, second_state, hub_session, first_group)
        """,
        then="waits_for_updates(lamp) & role(lamp) = group_member"
        " & current_session(lamp, lamp_session)"
        " & ~made_update_unavailable(hub_session, lamp_session, first_group)",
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
        name="host_transfer_ends",
        address="goal 4: a transfer from the host, one packet of it sent again, arrives whole and is forgotten",
        steps=ADMIT_LAMP
        + "issue_certificate(hub, second_state, second_certificate)"
        + link("hub", "lamp", "second_state")
        + """
            open_transfer(hub, hub_session, second_state, lamp_session, transfer, last_packet)
            take_setup(lamp, lamp_session, second_state, hub_session, transfer, last_packet,
                       own_limit)
            send_data(hub, hub_session, second_state, lamp_session, transfer, last_packet,
                      first_packet, more_packets)
            send_data(hub, hub_session, second_state, lamp_session, transfer, last_packet,
                      first_packet, more_packets)
            take_data(lamp, lamp_session, second_state, hub_session, transfer, first_packet,
                      more_packets)
            forget_packets(lamp, hub_session, transfer, first_packet)
            send_data(hub, hub_session, second_state, lamp_session, transfer, last_packet,
                      last_packet, end_of_transfer)
            take_data(lamp, lamp_session, second_state, hub_session, transfer, last_packet,
                      end_of_transfer)
            forget_transfers(lamp, hub_session, transfer)
            cancel_transfer(hub, lamp_session, transfer)
        """,
        then="accepted_data(lamp_session, hub_session, second_state, transfer, last_packet,"
        " end_of_transfer) & first_packet < last_packet"
        " & transfer_forgotten(lamp, hub_session, transfer)",
    ),
    Run(
        name="suspension_is_lifted",
        address="goal 9: a group member is suspended, then opens a transfer again",
        steps=ADMIT_LAMP
        + "issue_certificate(hub, second_state, second_certificate)"
        + link("hub", "lamp", "second_state")
        + """
            issue_certificate(hub, second_state, suspending_certificate)
            send_certificate(hub, hub_session, lamp_session, first_group, suspending_certificate)
            take_certificate(lamp, lamp_session, second_state, hub_session, first_group,
                             suspending_certificate)
            issue_certificate(hub, second_state, lifting_certificate)
            send_certificate(hub, hub_session, lamp_session, first_group, lifting_certificate)
            take_certificate(lamp, lamp_session, second_state, hub_session, first_group,
                             lifting_certificate)
            open_transfer(lamp, lamp_session, second_state, hub_session, transfer, last_packet)
        """,
        then="certificate_suspends(suspending_certificate, lamp)"
        " & was_accepted_certificate(lamp, suspending_certificate)"
        " & transfer_opened(lamp, hub_session, transfer, last_packet)",
    ),
    Run(
        name="members_exchange_a_transfer",
        address="goal 3: a transfer goes from one group member to another, not through the host",
        steps=BOOTSTRAP_LAMP
        + "bootstrap_device(hub, switch, first_state, switch_session)"
        + approve_state("hub", "first_group", "second_state", "hub_session", after="first_state")
        + """
            take_state_as_member(lamp, first_group, second_state, lamp_session)
            take_state_as_member(switch, first_group, second_state, switch_session)
            issue_certificate(hub, second_state, second_certificate)
        """
        + link("hub", "lamp", "second_state")
        + link("hub", "switch", "second_state")
        + link("switch", "lamp", "second_state")
        + """
            send_certificate(hub, hub_session, lamp_session, first_group, second_certificate)
            take_certificate(lamp, lamp_session, second_state, hub_session, first_group,
                             second_certificate)
            send_certificate(hub, hub_session, switch_session, first_group, second_certificate)
            take_certificate(switch, switch_session, second_state, hub_session, first_group,
                             second_certificate)
            open_transfer(switch, switch_session, second_state, lamp_session, transfer, last_packet)
            take_setup(lamp, lamp_session, second_state, switch_session, transfer, last_packet,
                       own_limit)
            send_data(switch, switch_session, second_state, lamp_session, transfer, last_packet,
                      last_packet, end_of_transfer)
            take_data(lamp, lamp_session, second_state, switch_session, transfer, last_packet,
                      end_of_transfer)
        """,
        then="accepted_data(lamp_session, switch_session, second_state, transfer, last_packet,"
        " end_of_transfer) & role(switch) = group_member & role(lamp) = group_member",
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
    if without := [run.name for run in RUNS if not RUN_ADDRESS.match(run.address)]:
        raise ModelError(f"no place in the goals: {', '.join(without)}")


def check_runs(model: str, jobs: int, folder: Path, report: Report) -> None:
    check_table_of_runs(model)

    def result_of(run: Run) -> tuple[bool, float]:
        begin = time.monotonic()
        possible = is_possible(variant_of(model, run), run.name, folder)
        return possible, time.monotonic() - begin

    for run, (possible, seconds) in run_together(jobs, result_of, RUNS):
        report.add(
            f"run {run.name}, {len(calls_of(run.steps))} steps, {seconds:.0f} s",
            run.address,
            "possible" if possible else "impossible",
            "possible",
        )
        if not possible:
            say_what_stops(model, run, folder)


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
        time_part(report, "reachability", partial(check_runs, model, arguments.jobs, folder, report))
    return report.end("runs")


if __name__ == "__main__":
    sys.exit(main())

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

Run: python3 models/bus-ivy/bus_ivy_reachability.py [--model FILE] [--keep DIRECTORY]
It needs ivy_check of the package ms-ivy on the PATH.
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
import time
from dataclasses import dataclass
from itertools import combinations
from pathlib import Path

from bus_ivy_controls import (
    EXPORTED_STEP,
    MODEL,
    START,
    ControlError,
    Report,
    part_of,
    run_ivy,
)

PROPERTIES_BEGIN = "# Properties: the axioms"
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
    goal: str
    steps: str
    then: str


CREATE_GROUP = """
bind_first_host(hub, hub_session)
owner_approves_state(first_state)
take_state_as_host(hub, first_group, first_state, hub_session)
"""

ADMIT_LAMP = (
    CREATE_GROUP
    + """
bootstrap_device(hub, lamp, first_state, lamp_session)
owner_approves_state(second_state)
take_state_as_host(hub, first_group, second_state, hub_session)
take_state_as_member(lamp, first_group, second_state, lamp_session)
"""
)

LINK_HUB_AND_LAMP = """
take_session(hub, second_state, lamp_session, first_group)
take_session(lamp, second_state, hub_session, first_group)
address_session(hub, hub_session, lamp_session, first_group)
address_session(lamp, lamp_session, hub_session, first_group)
hold_pipe(hub, hub_session, lamp_session, first_group)
hold_pipe(lamp, lamp_session, hub_session, first_group)
"""

# The attacker has the keys of the hub and a pipe with the lamp under them.
CAPTURE_HUB = """
attacker_compromises_device(hub)
attacker_addresses(hub_session, lamp_session, first_group)
take_session(lamp, second_state, hub_session, first_group)
address_session(lamp, lamp_session, hub_session, first_group)
hold_pipe(lamp, lamp_session, hub_session, first_group)
"""

RUNS = (
    Run(
        name="group_is_created",
        goal="Group Life Cycle, 1: the first host certifies the first group state",
        steps=CREATE_GROUP + "issue_certificate(hub, first_state, first_certificate)",
        then="role(hub) = host & ready(hub) & held_state(hub, first_state)",
    ),
    Run(
        name="last_session_ends",
        goal="Format 13.2: a device stops after the session of the largest boot count",
        steps="""
            bind_first_host(hub, hub_session)
            end_last_session(hub)
        """,
        then="was_stopped(hub)",
    ),
    Run(
        name="copied_own_key_stops_the_device",
        goal="goal 8: a device that sees its own key used elsewhere stops",
        steps="""
            bind_first_host(hub, hub_session)
            attacker_compromises_device(hub)
            attacker_begins_session(copied_session)
            attacker_announces(copied_session, first_group)
            raise_boot_count(hub, copied_session, first_group, raised_session)
        """,
        then="was_stopped(hub)",
    ),
    Run(
        name="compromised_host_bootstraps_a_device",
        goal="goal 8: a new device can meet a compromised host",
        steps=CREATE_GROUP
        + """
            attacker_compromises_device(hub)
            attacker_bootstraps_device(lamp, first_state, lamp_session)
        """,
        then="role(lamp) = bootstrapped & ~bootstrapped_by_host(hub, lamp)",
    ),
    Run(
        name="lost_host_is_replaced",
        goal="goal 10: a device from outside the group becomes the host, the former host is removed",
        steps=CREATE_GROUP
        + """
            owner_approves_state(recovery_state)
            enter_as_host(spare_hub, recovery_state, spare_hub_session)
            issue_certificate(spare_hub, recovery_state, recovery_certificate)
            take_removal(hub, first_group, recovery_state)
        """,
        then="role(spare_hub) = host & ready(spare_hub) & was_stopped(hub)",
    ),
    Run(
        name="device_is_admitted",
        goal="goal 2: a new device becomes a group member",
        steps=ADMIT_LAMP,
        then="role(lamp) = group_member & held_state(lamp, second_state)",
    ),
    Run(
        name="bootstrapped_device_has_a_pipe_with_the_host",
        goal="axiom 2: the host exchanges packets with a device that is not a group member yet",
        steps=CREATE_GROUP
        + "bootstrap_device(hub, lamp, first_state, lamp_session)"
        + LINK_HUB_AND_LAMP.replace("second_state", "first_state"),
        then="pipe(hub, lamp_session, first_group) & ~state_names(first_state, lamp)",
    ),
    Run(
        name="owner_key_thief_approves_a_state",
        goal="Residual risk: a stolen owner key approves group states of its epoch",
        steps=ADMIT_LAMP
        + """
            attacker_steals_owner_key(first_group)
            attacker_approves_state(forged_state)
            take_state_as_member(lamp, first_group, forged_state, lamp_session)
        """,
        then="held_state(lamp, forged_state) & ~owner_approved_state(forged_state)",
    ),
    Run(
        name="thief_leads_a_lagging_member_away",
        goal="Residual risk: a stolen key of an epoch leads a group member into another branch",
        steps=ADMIT_LAMP
        + """
            owner_updates_key(first_group, second_group)
            attacker_steals_owner_key(second_group)
            attacker_updates_key(first_group, forged_group)
            take_owner_key_update(lamp, first_group, forged_group, next_lamp_session)
            attacker_approves_closure(forged_group)
            take_closure(lamp, forged_group)
        """,
        then="was_stopped(lamp) & ~owner_made_group(forged_group)",
    ),
    Run(
        name="group_is_closed",
        goal="goal 10: the closure stops a group member, the host goes on to tell the others",
        steps=ADMIT_LAMP
        + """
            owner_approves_closure(first_group)
            take_closure(lamp, first_group)
            take_closure(hub, first_group)
            start_session(hub, next_hub_session)
        """,
        then="was_stopped(lamp) & role(hub) = host_after_closure & current_session(hub, next_hub_session)",
    ),
    Run(
        name="absent_member_passes_two_epochs",
        goal="goal 10: a group member passes through the epochs it missed",
        steps=ADMIT_LAMP
        + """
            owner_updates_key(first_group, second_group)
            take_owner_key_update(hub, first_group, second_group, second_hub_session)
            owner_updates_key(second_group, third_group)
            take_owner_key_update(hub, second_group, third_group, third_hub_session)
            owner_approves_state(third_state)
            take_state_as_host(hub, third_group, third_state, third_hub_session)
            take_state_as_member(lamp, first_group, third_state, next_lamp_session)
        """,
        then="held_group(lamp, third_group) & was_held_group(lamp, second_group)"
        " & current_session(lamp, next_lamp_session)",
    ),
    Run(
        name="copied_key_is_revoked",
        goal="goal 8: the host revokes a copied key, and the device with that key stops",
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
        name="lagging_member_cannot_be_brought_on",
        goal="goal 10: the host no longer keeps the updates that a group member needs",
        steps=ADMIT_LAMP
        + """
            owner_updates_key(first_group, second_group)
            take_owner_key_update(hub, first_group, second_group, second_hub_session)
            drop_owner_key_updates(hub, oldest_kept_epoch)
        """
        + LINK_HUB_AND_LAMP.replace("hub_session", "second_hub_session")
        + """
            send_update_unavailable(hub, second_hub_session, lamp_session, first_group)
            take_update_unavailable(lamp, lamp_session, second_state, second_hub_session,
                                    first_group)
        """,
        then="was_stopped(lamp) & role(hub) = host",
    ),
    Run(
        name="compromised_host_stops_a_member",
        goal="goal 8: a compromised host can tell a group member that it cannot be brought on",
        steps=ADMIT_LAMP
        + CAPTURE_HUB
        + """
            attacker_seals_update_unavailable(hub_session, lamp_session, first_group)
            take_update_unavailable(lamp, lamp_session, second_state, hub_session, first_group)
        """,
        then="was_stopped(lamp)",
    ),
    Run(
        name="host_is_changed",
        goal="goal 10: another group member becomes the host and certifies for the former one",
        steps=CREATE_GROUP
        + """
            bootstrap_device(hub, lamp, first_state, lamp_session)
            owner_approves_state(second_state)
            take_state_as_host(lamp, first_group, second_state, lamp_session)
            issue_certificate(lamp, second_state, second_certificate)
            take_state_as_member(hub, first_group, second_state, hub_session)
        """
        + LINK_HUB_AND_LAMP
        + """
            send_certificate(lamp, lamp_session, hub_session, first_group, second_certificate)
            take_certificate(hub, hub_session, second_state, lamp_session, first_group,
                             second_certificate)
        """,
        then="role(lamp) = host & role(hub) = group_member & ready(hub)",
    ),
    Run(
        name="compromised_host_sends_as_the_host",
        goal="goal 8: the attacker suspends and sends with the keys of the host",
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
        goal="goals 3 and 4: a transfer from the host arrives whole and both sides forget it",
        steps=ADMIT_LAMP
        + "issue_certificate(hub, second_state, second_certificate)"
        + LINK_HUB_AND_LAMP
        + """
            open_transfer(hub, hub_session, second_state, lamp_session, transfer, last_packet)
            take_setup(lamp, lamp_session, second_state, hub_session, transfer, last_packet,
                       own_limit)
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
        goal="goal 9: a group member is suspended, then opens a transfer again",
        steps=ADMIT_LAMP
        + "issue_certificate(hub, second_state, second_certificate)"
        + LINK_HUB_AND_LAMP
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
        goal="goals 3 and 7: a transfer goes from one group member to another, not through the host",
        steps=CREATE_GROUP
        + """
            bootstrap_device(hub, lamp, first_state, lamp_session)
            bootstrap_device(hub, switch, first_state, switch_session)
            owner_approves_state(second_state)
            take_state_as_host(hub, first_group, second_state, hub_session)
            take_state_as_member(lamp, first_group, second_state, lamp_session)
            take_state_as_member(switch, first_group, second_state, switch_session)
            issue_certificate(hub, second_state, second_certificate)
        """
        + LINK_HUB_AND_LAMP
        + LINK_HUB_AND_LAMP.replace("lamp", "switch")
        + LINK_HUB_AND_LAMP.replace("hub", "switch")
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
            raise ControlError(f"{run.name}: the model has no step {step} with these arguments")
        for name, kind in zip(arguments, types[step], strict=True):
            if names.setdefault(name, kind) != kind:
                raise ControlError(f"{run.name}: {name} is of two types")
    known = {"first_group", "more_packets", "end_of_transfer"}
    return {name: kind for name, kind in names.items() if name not in known}


def variant_of(model: str, run: Run, length: int | None = None) -> str:
    """Gives the model with the run, or its first steps, after the start and without properties."""
    text, mark, _ = model.partition(PROPERTIES_BEGIN)
    if not mark:
        raise ControlError(f"the model does not have the line: {PROPERTIES_BEGIN}")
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
        raise ControlError(f"the tool gives no result for {name}")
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


def check_every_step_is_in_a_run(model: str) -> None:
    in_runs = {step for run in RUNS for step, _ in calls_of(run.steps)}
    if missed := set(EXPORTED_STEP.findall(model)) ^ in_runs:
        raise ControlError(f"not in the model or in no run: {', '.join(sorted(missed))}")


def check_runs(model: str, folder: Path, report: Report) -> None:
    check_every_step_is_in_a_run(model)
    for run in RUNS:
        begin = time.monotonic()
        possible = is_possible(variant_of(model, run), run.name, folder)
        length = len(calls_of(run.steps))
        seconds = time.monotonic() - begin
        report.add(
            f"run {run.name}, {length} steps, {seconds:.0f} s ({run.goal})",
            "possible" if possible else "impossible",
            "possible",
        )
        if not possible:
            say_what_stops(model, run, folder)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", maxsplit=1)[0])
    parser.add_argument("--model", type=Path, default=MODEL)
    parser.add_argument("--keep", type=Path, help="keep the variants and the output here")
    arguments = parser.parse_args()
    model = arguments.model.read_text(encoding="utf-8")
    report = Report()
    with tempfile.TemporaryDirectory() as temporary:
        folder = arguments.keep or Path(temporary)
        folder.mkdir(parents=True, exist_ok=True)
        report.time_part("reachability", check_runs, model, folder)
    print(f"runs: {report.passed + report.failed}, possible: {report.passed}")
    print("SOME FAILED" if report.failed else "ALL PASS")
    return 1 if report.failed else 0


if __name__ == "__main__":
    sys.exit(main())

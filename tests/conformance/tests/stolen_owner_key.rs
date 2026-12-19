// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Runs of the bus model in which the adversary holds a next owner key: a second group owner's tool
//! started from a copy of the records of the group owner's tool, as an attacker who copied its
//! storage would start it. With the next owner key of an epoch it moves the group and closes it;
//! with the next owner key of an epoch the group has left it closes the group only for the devices
//! still in that epoch. `tests/model.toml` names the runs each test plays; the oracle checks the
//! model's properties after every step.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::update_owner_key;
use cpb_conformance::group::{Group, event_kinds, group_with_members, reported, settle_network, state_of, step_ok};
use cpb_conformance::observe::required;
use cpb_conformance::runs::{member_at, run_suite};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_event_kind, cpb_role, cpb_stop_reason};

/// The seed of every run in this file.
const SEED: u64 = 0x5354_4f4c_454e_3031;
/// One group member.
const ONE_MEMBER: usize = 1;

/// A second tool started from a copy of the records the tool of `group` holds now; gives its
/// position.
fn tool_from_a_copy(world: &mut World, test: &str, group: &Group) -> Result<usize, Failure> {
    let copy = world.tools.get(group.tool).ok_or("the group has no tool")?.store.clone();
    let thief = world.add_tool("copied tool", group.suite);
    world.tools.get_mut(thief).ok_or("the copied tool was not added")?.store.restore(&copy);
    let call = world.start_tool(thief)?;
    step_ok(world, test, "api.md 5.2, 8", call)?;
    Ok(thief)
}

/// A second tool started from a copy of the group owner's tool's records holds the next owner key
/// of the epoch: the owner key update it approves moves the host and the group member to the next
/// epoch (run 70), and the group closure it sends ends the group: the group member stops and the
/// host goes on after the closure (run 71).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_copy_of_the_tools_records_moves_and_closes_the_group() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/stolen_owner_key.rs::a_copy_of_the_tools_records_moves_and_closes_the_group";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, run_suite(TEST)?, ONE_MEMBER)?;
    let member = member_at(&group, 0)?;
    let host = group.host.device;
    let thief = tool_from_a_copy(&mut world, TEST, &group)?;
    let before = state_of(&mut world, host)?.epoch;
    let mark = world.mark();
    let call = world.update_owner_key(thief)?;
    step_ok(&world, TEST, "api.md 8, format 6.5", call)?;
    settle_network(&mut world, TEST)?;
    let host_epoch = state_of(&mut world, host)?.epoch;
    let member_epoch = state_of(&mut world, member.device)?.epoch;
    let mut failed = Vec::new();
    let claim = required(
        TEST,
        &[],
        "models/bus/bus_traces.pyv.part, run 70; format 6.5, 15",
        "the owner key update that a copy of the tool's records approves with the next owner key it holds moves the \
         host and the group member to the next epoch: CPB_EVENT_EPOCH_CHANGED",
    );
    let observed = format!(
        "epoch {before}; host then {host_epoch}, member then {member_epoch}; host events: {}",
        event_kinds(&world, Participant::Device(host), mark)
    );
    let moved = host_epoch == before.saturating_add(1)
        && member_epoch == host_epoch
        && reported(&world, Participant::Device(host), mark, cpb_event_kind::CPB_EVENT_EPOCH_CHANGED);
    if record(&world, claim, &observed, moved)? == Outcome::Failed {
        failed.push(observed);
    }
    let mark = world.mark();
    let call = world.close_group(thief)?;
    step_ok(&world, TEST, "api.md 8, format 6.6", call)?;
    settle_network(&mut world, TEST)?;
    let host_state = state_of(&mut world, host)?;
    let member_state = state_of(&mut world, member.device)?;
    let claim = required(
        TEST,
        &[],
        "models/bus/bus_traces.pyv.part, run 71; format 6.6, 15",
        "the group closure that the copy of the tool's records sends ends the group: the group member stops with \
         CPB_STOP_GROUP_CLOSED and the host goes on as CPB_ROLE_HOST_AFTER_CLOSURE",
    );
    let observed = format!(
        "host role {:?}; member role {:?}, stop reason {:?}; member events: {}",
        host_state.role,
        member_state.role,
        member_state.stop_reason,
        event_kinds(&world, Participant::Device(member.device), mark)
    );
    let closed = host_state.role == cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE
        && member_state.role == cpb_role::CPB_ROLE_STOPPED
        && member_state.stop_reason == cpb_stop_reason::CPB_STOP_GROUP_CLOSED;
    if record(&world, claim, &observed, closed)? == Outcome::Failed {
        failed.push(observed);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The records of the group owner's tool are copied; the tool then moves the group to the next
/// epoch while a group member is out of reach. A second tool started from the copy holds the next
/// owner key of the epoch the group left, which is the owner key of the new one, and the group
/// closure of that earlier epoch approved in advance: the closure it sends ends the group for the
/// group member still in that epoch, and the host, which moved, goes on as the host (run 72).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_stolen_key_closes_the_group_only_for_the_epoch_it_was_next_in() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/stolen_owner_key.rs::a_stolen_key_closes_the_group_only_for_the_epoch_it_was_next_in";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, run_suite(TEST)?, ONE_MEMBER)?;
    let member = member_at(&group, 0)?;
    let host = group.host.device;
    let thief = tool_from_a_copy(&mut world, TEST, &group)?;
    let participant = Participant::Device(member.device);
    world.isolated.push(participant);
    update_owner_key(&mut world, TEST, &group)?;
    world.isolated.retain(|isolated| *isolated != participant);
    let host_epoch = state_of(&mut world, host)?.epoch;
    let mark = world.mark();
    let call = world.close_group(thief)?;
    step_ok(&world, TEST, "api.md 8, format 6.6", call)?;
    settle_network(&mut world, TEST)?;
    let host_state = state_of(&mut world, host)?;
    let member_state = state_of(&mut world, member.device)?;
    let claim = required(
        TEST,
        &[],
        "models/bus/bus_traces.pyv.part, run 72; format 6.6, 15",
        "the group closure of an earlier epoch, sent by a copy of the tool's records made in that epoch, ends the \
         group for the group member still in that epoch (CPB_STOP_GROUP_CLOSED); the host, which moved, stays the \
         host in its epoch",
    );
    let observed = format!(
        "host role {:?}, epoch {} (moved to {host_epoch}); member role {:?}, stop reason {:?}; member events: {}",
        host_state.role,
        host_state.epoch,
        member_state.role,
        member_state.stop_reason,
        event_kinds(&world, participant, mark)
    );
    let held = host_state.role == cpb_role::CPB_ROLE_HOST
        && host_state.epoch == host_epoch
        && member_state.role == cpb_role::CPB_ROLE_STOPPED
        && member_state.stop_reason == cpb_stop_reason::CPB_STOP_GROUP_CLOSED;
    record(&world, claim, &observed, held)?;
    fail_if_any(TEST, SEED, &if held { Vec::new() } else { vec![observed] })
}

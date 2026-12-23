// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Runs of the bus model in which the adversary holds a next owner key: a device of the adversary is
//! given the group copy the group owner saved and answers the signature requests with the stolen
//! keys, as an attacker who copied the storage of the group owner would. With the next owner key of
//! an epoch it moves the group, hosts it and closes it; with the next owner key of an epoch the group
//! has left it closes the group only for the devices still in that epoch. `tests/model.toml` names
//! the runs each test plays; the oracle checks the model's properties after every step.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::update_owner_key;
use cpb_conformance::group::{
    Group, Member, event_kinds, group_with_members, new_device, reported, settle_network, state_of, step_ok,
};
use cpb_conformance::manage::{FormerHost, close_group, give_group_copy, last_group_copy, move_host, next_owner_keys};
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
/// The display name the adversary gives its device.
const THIEF_NAME: &[u8] = b"device of the adversary";

/// A new device of the adversary, which holds the stolen owner keys of `group`.
fn device_of_the_adversary(world: &mut World, test: &str, group: &Group) -> Result<Member, Failure> {
    let device = new_device(world, test, "device of the adversary", group.suite)?;
    let key = world.device_key(device)?;
    let reference = world.key_reference_of(device)?;
    Ok(Member { device, key, reference, line: 0, name: THIEF_NAME.to_vec() })
}

/// The adversary holds the next owner key of the epoch and the group copy: the owner key update it
/// signs on its device, and the group state it signs with the key that update reveals, move the host
/// and the group member to the next epoch (run `attacker_with_the_next_owner_key_begins_an_epoch`),
/// where the host before is a group member. The group closure it then signs ends the group for both
/// (run `attacker_with_the_next_owner_key_closes_the_group`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_stolen_next_owner_key_moves_and_closes_the_group() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/stolen_owner_key.rs::a_stolen_next_owner_key_moves_and_closes_the_group";
    let mut world = World::new(SEED);
    let mut group = group_with_members(&mut world, TEST, run_suite(TEST)?, ONE_MEMBER)?;
    let member = member_at(&group, 0)?;
    let host = group.host.device;
    let thief = device_of_the_adversary(&mut world, TEST, &group)?;
    let before = state_of(&mut world, host)?.epoch;
    let mark = world.mark();
    move_host(&mut world, TEST, &mut group, &thief, FormerHost::Stays)?;
    let host_state = state_of(&mut world, host)?;
    let member_epoch = state_of(&mut world, member.device)?.epoch;
    let mut failed = Vec::new();
    let claim = required(
        TEST,
        &[],
        "models/bus/bus_traces.pyv.part, run attacker_with_the_next_owner_key_begins_an_epoch; format 6.5, 11.6, 15",
        "the owner key update signed with the stolen next owner key moves the host and the group member to the next \
         epoch; the host reports CPB_EVENT_HOST_LOST and is a group member",
    );
    let observed = format!(
        "epoch {before}; host then {}, role {:?}; member then {member_epoch}; host events: {}",
        host_state.epoch,
        host_state.role,
        event_kinds(&world, Participant::Device(host), mark)
    );
    let told = reported(&world, Participant::Device(host), mark, cpb_event_kind::CPB_EVENT_HOST_LOST);
    let moved = host_state.epoch == before.saturating_add(1)
        && member_epoch == host_state.epoch
        && host_state.role == cpb_role::CPB_ROLE_MEMBER
        && told;
    if record(&world, claim, &observed, moved)? == Outcome::Failed {
        failed.push(observed);
    }
    let mark = world.mark();
    close_group(&mut world, TEST, &group)?;
    let mut ended = Vec::new();
    for device in [host, member.device] {
        let state = state_of(&mut world, device)?;
        ended.push((state.role, state.stop_reason));
    }
    let claim = required(
        TEST,
        &[],
        "models/bus/bus_traces.pyv.part, run attacker_with_the_next_owner_key_closes_the_group; format 6.6, 15",
        "the group closure signed with the stolen next owner key ends the group: the host before and the group \
         member stop with CPB_STOP_GROUP_CLOSED",
    );
    let observed = format!(
        "(role, stop reason) of the host before and the member: {ended:?}; member events: {}",
        event_kinds(&world, Participant::Device(member.device), mark)
    );
    let closed = ended.iter().all(|end| *end == (cpb_role::CPB_ROLE_STOPPED, cpb_stop_reason::CPB_STOP_GROUP_CLOSED));
    if record(&world, claim, &observed, closed)? == Outcome::Failed {
        failed.push(observed);
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group closure of the current epoch of `group`, which the adversary signs on `thief` after it gave
/// it the group copy (format 6.6, 11.6).
fn closure_of_the_adversary(world: &mut World, test: &str, group: &Group, thief: &Member) -> Result<Vec<u8>, Failure> {
    let copy = last_group_copy(world, group)?;
    give_group_copy(world, test, group, thief.device, &copy)?;
    let (next, _) = next_owner_keys(world, group)?;
    let call = world.sign_group_closure(thief.device, &next)?;
    step_ok(world, test, "api.md 8.4, format 6.6, 11.6", call)?;
    let given = world.given_to_application.iter().rev().find(|(device, _)| *device == thief.device);
    given.map(|(_, closure)| closure.clone()).ok_or_else(|| Failure::from("the device gave no group closure"))
}

/// The adversary holds the next owner key of an epoch the group has left, which is the owner key of the
/// epoch after it: the group closure of the earlier epoch it signs ends the group for the group member
/// still in that epoch, and the host, which moved, goes on as the host (run
/// `stolen_current_owner_key_closes_the_group_for_a_late_member`).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_stolen_key_closes_the_group_only_for_the_epoch_it_was_next_in() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/stolen_owner_key.rs::a_stolen_key_closes_the_group_only_for_the_epoch_it_was_next_in";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, run_suite(TEST)?, ONE_MEMBER)?;
    let member = member_at(&group, 0)?;
    let host = group.host.device;
    let thief = device_of_the_adversary(&mut world, TEST, &group)?;
    let closure = closure_of_the_adversary(&mut world, TEST, &group, &thief)?;
    let participant = Participant::Device(member.device);
    world.isolated.push(participant);
    update_owner_key(&mut world, TEST, &group)?;
    world.isolated.retain(|isolated| *isolated != participant);
    let host_epoch = state_of(&mut world, host)?.epoch;
    let mark = world.mark();
    world.send_from_owner(group.owner, closure)?;
    settle_network(&mut world, TEST)?;
    let host_state = state_of(&mut world, host)?;
    let member_state = state_of(&mut world, member.device)?;
    let claim = required(
        TEST,
        &[],
        "models/bus/bus_traces.pyv.part, run stolen_current_owner_key_closes_the_group_for_a_late_member; format 6.6, \
         15",
        "the group closure of an earlier epoch, signed with the stolen next owner key of that epoch, ends the \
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

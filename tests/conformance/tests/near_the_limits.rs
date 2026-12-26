// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group whose numbers reach their largest values (`docs/spec/format.md`, Section 13.2). A captured host
//! begins it near them, as a group that has lived that long: a device that enters a group cannot tell which of
//! its epochs and group states were before. At each largest value the group works as before, every device
//! holds the records of its state and no other and takes its full load, and then it goes on in the one way that
//! the text leaves.
//!
//! The boot count is in `captured_sender.rs`, and the count of failed packets in `failed_packets.rs`.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::Failure;
use cpb_conformance::at_rest::rest;
use cpb_conformance::captured::{Beginning, Captured, bootstrap_with_captured_code, captured_host_group_from};
use cpb_conformance::full_load::check_full_load;
use cpb_conformance::group::{Group, admit_held_devices, begin_member_sessions, new_device, settle_network, state_of};
use cpb_conformance::group::{reported, step, step_ok};
use cpb_conformance::json::{self, Value};
use cpb_conformance::lives::a_transfer_passes;
use cpb_conformance::manage::{
    Change, FormerHost, approve, approve_on_captured_host, close_group, give_group_copy, last_group_copy, move_host,
    recovery_keys,
};
use cpb_conformance::observe::supported_suites;
use cpb_simulator::{Participant, World};
use cpb_sys::{
    CPB_CLOSURE_STATE_NUMBER, CPB_FIRST_GROUP_STATE_NUMBER, CPB_MAX_EPOCH, cpb_cipher_suite, cpb_event_kind, cpb_role,
    cpb_status, cpb_stop_reason,
};

const SEED: u64 = 0x4C49_4D49_5453;
/// Core group members besides the captured host.
const MEMBERS: usize = 2;
/// The largest number of a group state (format 6.1).
const LAST_GROUP_STATE: u32 = CPB_CLOSURE_STATE_NUMBER - 1;
/// The group states the group owner approves up to the largest number: one admits the group members.
const GROUP_STATES_LEFT: u32 = 2;
/// The largest host number (format 13.2).
const LAST_HOST_NUMBER: u32 = u32::MAX;
const LIMITS: &str = "format 13.2";

/// The largest epoch.
fn last_epoch() -> Result<u16, Failure> {
    Ok(u16::try_from(CPB_MAX_EPOCH).map_err(|_| "an epoch beyond its field")?)
}

/// A group that a captured host begins at `beginning`, with `MEMBERS` core group members, which hold the
/// sessions of each other in the group state after it.
fn group_from(
    world: &mut World,
    test: &str,
    captured: &Captured,
    suite: cpb_cipher_suite,
    beginning: Beginning,
) -> Result<Group, Failure> {
    let (mut group, host) = captured_host_group_from(world, test, captured, suite, beginning)?;
    for number in 1..=MEMBERS {
        let name = format!("member {number}");
        let device = new_device(world, test, &name, suite)?;
        bootstrap_with_captured_code(world, test, captured, &host, device, name.as_bytes())?;
    }
    admit_held_devices(world, test, &mut group)?;
    begin_member_sessions(world, test, &group)?;
    Ok(group)
}

/// Every core device of the group is ready in the group state `number` of `epoch`, and transfers pass between
/// any two of them; at rest each holds the records of its state and no other and takes its full load, and so it
/// is again after that.
fn works_at(world: &mut World, test: &str, group: &Group, (epoch, number): (u16, u32)) -> Result<(), Failure> {
    let host = group.captured_host.is_none().then_some(&group.host);
    let devices: Vec<_> = host.into_iter().chain(&group.members).cloned().collect();
    for device in &devices {
        let state = state_of(world, device.device)?;
        step(
            world,
            test,
            LIMITS,
            &format!("each device of the group is ready in the group state {number} of the epoch {epoch}"),
            &format!(
                "device {}: role {:?}, ready {}, epoch {}, group state {}",
                device.device, state.role, state.ready, state.epoch, state.group_state_number
            ),
            state.ready && (state.epoch, state.group_state_number) == (epoch, number),
        )?;
    }
    for sender in &devices {
        for receiver in devices.iter().filter(|receiver| receiver.reference != sender.reference) {
            a_transfer_passes(world, test, sender, receiver)?;
        }
    }
    rest(world, test, "with a number at its largest value")?;
    check_full_load(world, test)?;
    settle_network(world, test)?;
    rest(world, test, "after the full load, with a number at its largest value")?;
    Ok(())
}

/// The group closure of the group owner stops every core group member (format 6.6).
fn closes(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    close_group(world, test, group)?;
    for member in &group.members {
        let state = state_of(world, member.device)?;
        step(
            world,
            test,
            "format 6.6, 13.2",
            "at the largest number the group still ends by a group closure: each group member stops with \
             CPB_STOP_GROUP_CLOSED",
            &format!("device {}: role {:?}, stop reason {:?}", member.device, state.role, state.stop_reason),
            state.role == cpb_role::CPB_ROLE_STOPPED && state.stop_reason == cpb_stop_reason::CPB_STOP_GROUP_CLOSED,
        )?;
    }
    Ok(())
}

/// A group whose captured host holds the last group state that an epoch can have; the group members took it.
fn in_the_last_group_state(
    world: &mut World,
    test: &str,
    captured: &Captured,
    suite: cpb_cipher_suite,
) -> Result<(Group, u16), Failure> {
    let group_state_number = LAST_GROUP_STATE.saturating_sub(GROUP_STATES_LEFT);
    let beginning = Beginning { group_state_number, ..Beginning::default() };
    let group = group_from(world, test, captured, suite, beginning)?;
    approve_on_captured_host(world, &group, Vec::new())?;
    settle_network(world, test)?;
    works_at(world, test, &group, (beginning.epoch, LAST_GROUP_STATE))?;
    Ok((group, beginning.epoch))
}

/// The largest group state number and in it the largest host number: the group members take both and work on,
/// and an owner key update brings them to the first group state of the next epoch, on a core host.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_goes_on_from_the_last_group_state_of_an_epoch_into_the_next() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/near_the_limits.rs::a_group_goes_on_from_the_last_group_state_of_an_epoch_into_the_next";
    for suite in supported_suites() {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, epoch) = in_the_last_group_state(&mut world, TEST, &captured, suite)?;
        let host = group.captured_host.clone().ok_or("the group has no captured host")?;
        let changes = json::object([("host_number", Value::Number(i128::from(LAST_HOST_NUMBER)))]);
        captured.command(&mut world, &host, "certify", [("changes", changes)])?;
        settle_network(&mut world, TEST)?;
        for member in &group.members {
            let state = state_of(&mut world, member.device)?;
            step(
                &world,
                TEST,
                "format 6.7, 13.2",
                "a group member takes the group state certificate with the largest host number",
                &format!("device {}: host number {}", member.device, state.host_number),
                state.host_number == LAST_HOST_NUMBER,
            )?;
        }
        works_at(&mut world, TEST, &group, (epoch, LAST_GROUP_STATE))?;
        let new_host = group.members.first().cloned().ok_or("the group has no member")?;
        move_host(&mut world, TEST, &mut group, &new_host, FormerHost::Stays)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        works_at(&mut world, TEST, &group, (epoch.saturating_add(1), CPB_FIRST_GROUP_STATE_NUMBER))?;
    }
    Ok(())
}

/// The group closure is later than the last group state of an epoch.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_closes_in_the_last_group_state_of_an_epoch() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/near_the_limits.rs::a_group_closes_in_the_last_group_state_of_an_epoch";
    for suite in supported_suites() {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, _) = in_the_last_group_state(&mut world, TEST, &captured, suite)?;
        closes(&mut world, TEST, &group)?;
    }
    Ok(())
}

/// The core at `device` makes no owner key update in the last epoch and stays in it.
fn makes_no_owner_key_update(world: &mut World, test: &str, group: &Group, device: usize) -> Result<(), Failure> {
    let before = state_of(world, device)?;
    let mark = world.mark();
    let (next, after) = recovery_keys(world, group)?;
    let call = world.update_owner_key(device, &next, &after)?;
    settle_network(world, test)?;
    let state = state_of(world, device)?;
    let is_moved = reported(world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_EPOCH_CHANGED);
    step(
        world,
        test,
        "format 11.6, 13.2; api.md A.4",
        "in the epoch max_epoch the owner key no longer changes: cpb_core_update_owner_key gives \
         CPB_STATUS_NUMBER_EXHAUSTED and the device stays what it is",
        &format!(
            "device {device}: {:?}; role {:?} and epoch {} before, {:?} and {} after; CPB_EVENT_EPOCH_CHANGED: {is_moved}",
            call.status, before.role, before.epoch, state.role, state.epoch
        ),
        call.status == cpb_status::CPB_STATUS_NUMBER_EXHAUSTED
            && !is_moved
            && (state.role, state.epoch) == (before.role, before.epoch),
    )
}

/// The host that an owner key update brought to the last epoch makes no other, nor does a group member with the
/// group copy; no device takes one that the group owner signed all the same. The group goes on in that epoch
/// with group states of its own, and it ends by a group closure.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_goes_on_in_the_last_epoch_and_leaves_it_no_more() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/near_the_limits.rs::a_group_goes_on_in_the_last_epoch_and_leaves_it_no_more";
    /// The address of a message from no device of the group.
    const FROM_NOWHERE: &[u8] = b"nowhere";
    let last = last_epoch()?;
    for suite in supported_suites() {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let beginning = Beginning { epoch: last.saturating_sub(1), ..Beginning::default() };
        let mut group = group_from(&mut world, TEST, &captured, suite, beginning)?;
        let new_host = group.members.first().cloned().ok_or("the group has no member")?;
        move_host(&mut world, TEST, &mut group, &new_host, FormerHost::Stays)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        works_at(&mut world, TEST, &group, (last, CPB_FIRST_GROUP_STATE_NUMBER))?;

        makes_no_owner_key_update(&mut world, TEST, &group, group.host.device)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let copy = last_group_copy(&world, &group)?;
        give_group_copy(&mut world, TEST, &group, member.device, &copy)?;
        makes_no_owner_key_update(&mut world, TEST, &group, member.device)?;

        let store = group.store.clone().ok_or("the group has no key store")?;
        let update = captured.owner_message(&store.keys, "owner_key_update", [])?;
        let mark = world.mark();
        for device in [group.host.device, member.device] {
            world.inject(Participant::Device(device), FROM_NOWHERE, update.clone())?;
        }
        settle_network(&mut world, TEST)?;
        for device in [group.host.device, member.device] {
            let state = state_of(&mut world, device)?;
            let is_moved = reported(&world, Participant::Device(device), mark, cpb_event_kind::CPB_EVENT_EPOCH_CHANGED);
            step(
                &world,
                TEST,
                "format 6.5, 13.2",
                "no device takes an owner key update that leaves the epoch max_epoch, though the group owner signed it",
                &format!("device {device}: epoch {}; CPB_EVENT_EPOCH_CHANGED: {is_moved}", state.epoch),
                state.epoch == last && !is_moved,
            )?;
        }

        approve(&mut world, TEST, &group, &[Change::GroupName(b"group in its last epoch")])?;
        works_at(&mut world, TEST, &group, (last, CPB_FIRST_GROUP_STATE_NUMBER.saturating_add(1)))?;
        closes(&mut world, TEST, &group)?;
        let call = world.start_session(group.host.device)?;
        step_ok(&world, TEST, "api.md 7.1, format 6.6", call)?;
    }
    Ok(())
}

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a host and a group member take from a captured group member under the keys of an epoch of which
//! they hold no group state yet. The group owner has updated the owner key, every device of the group is in
//! the next epoch with a new session, and each still holds the group state of the epoch before: a number of
//! that group state is, under those keys, of another group state (format 6.5, 9.5, 9.11, 9.13).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    Captured, CapturedDevice, Content, holds_pipe_with, join, owner_held_group, sealed, start_and_pair, steps_since,
    supported_suites, took_step,
};
use cpb_conformance::catalog::rename_group;
use cpb_conformance::group::{
    Group, Member, admit_held_devices, begin_member_sessions, bootstrap_with_host_code, event_kinds, new_device,
    reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::manage::{owner_moved, recovery_keys};
use cpb_conformance::observe::{epoch_of_group_state, required};
use cpb_conformance::runs::member_at;
use cpb_conformance::states::{discard_claim, discards_naming_one_of};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_event_kind};

/// The seed of every run in this file.
const SEED: u64 = 0x4341_5054_4550_4F43;
/// The display name of the group in the first group state of the new epoch.
const NAME_IN_THE_NEW_EPOCH: &[u8] = b"group of the new epoch";
/// The transport address the owner key update comes from: anyone may deliver it.
const OWNER_ADDRESS: &[u8] = b"owner";
/// How far above the number of the group state of the host another number stands that a state request names.
const ANOTHER_NUMBER: u32 = 7;
/// What the log may name for a packet of a group state of another epoch than the one the device holds: the
/// text has no name for the two together.
const OF_ANOTHER_GROUP_STATE: [cpb_check; 2] = [cpb_check::CPB_CHECK_GROUP_STATE_NUMBER, cpb_check::CPB_CHECK_EPOCH];

/// A group in the epoch after that of the group state every device holds.
struct AheadOfItsState {
    world: World,
    captured: Captured,
    group: Group,
    /// The group member with a core.
    member: Member,
    /// The captured group member, which holds a pipe of the new epoch with the host and with `member`.
    sender: CapturedDevice,
    /// The number of the group state of the epoch before.
    number: u32,
}

/// A core host, a core group member and a captured one take the same owner key update, and the captured one
/// begins a session in the new epoch, in which it holds a pipe with each of the two.
fn ahead_of_its_state(test: &str, suite: cpb_cipher_suite) -> Result<AheadOfItsState, Failure> {
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let (mut group, owner) = owner_held_group(&mut world, test, &captured, suite)?;
    let device = new_device(&mut world, test, "member", suite)?;
    bootstrap_with_host_code(&mut world, test, &group, device, b"member")?;
    admit_held_devices(&mut world, test, &mut group)?;
    let sender = join(&mut world, test, &captured, &mut group, "captured member")?;
    begin_member_sessions(&mut world, test, &group)?;
    let (host, member) = (group.host.device, member_at(&group, 0)?);
    let before = state_of(&mut world, host)?;
    let (next, after) = recovery_keys(&mut world, &group)?;
    let update = captured.owner_message(&owner, "owner_key_update", [("after", json::hex(&after))])?;
    world.inject(Participant::Device(member.device), OWNER_ADDRESS, update.clone())?;
    let call = world.update_owner_key(host, &next, &after)?;
    step_ok(&world, test, "api.md 8.4, format 11.4", call)?;
    owner_moved(&mut world, &group, &after)?;
    settle_network(&mut world, test)?;
    captured.command(&mut world, &sender, "pass_epoch", [("update", json::hex(&update))])?;
    settle_network(&mut world, test)?;
    start_and_pair(&mut world, test, &captured, &sender, &group.host.reference)?;
    let paired = holds_pipe_with(&mut world, &captured, &sender, &member.reference)?;
    let of_state = epoch_of_group_state(&world, member.device);
    let mut shown = Vec::new();
    for device in [host, member.device] {
        let state = state_of(&mut world, device)?;
        shown.push((state.epoch, state.group_state_number));
    }
    let expected = (before.epoch.saturating_add(1), before.group_state_number);
    step(
        &world,
        test,
        "format 6.5, 7.2, 7.5, 11.4",
        "after an owner key update the host and the group members are in the next epoch, hold the group state of the \
         epoch before and make their pipes again",
        &format!(
            "epoch and group state number {shown:?}, epoch of the group state {of_state:?}; pipe between the group \
             members {paired}"
        ),
        paired && of_state == Some(before.epoch) && shown.iter().all(|state| *state == expected),
    )?;
    Ok(AheadOfItsState { world, captured, group, member, sender, number: before.group_state_number })
}

/// Whether the key that sealed a packet the device was given since `mark` opened it: its log names no
/// failed key.
fn was_opened(world: &World, device: usize, mark: usize) -> bool {
    let logs = world.logs_since(Participant::Device(device), mark);
    !logs.iter().any(|log| log.check == cpb_check::CPB_CHECK_PACKET_KEY)
}

/// Every device is in the epoch after that of the group state it holds. A captured group member seals under
/// the keys of that epoch a setup packet for the host and a line packet and a display name packet for another
/// group member, each with the number of the group state all of them hold: the receiver discards it, for under
/// those keys the number is of a group state of the new epoch. Once the group owner has approved the first group state of the epoch
/// the host takes a setup packet that names it (format 9.5, 9.13, 9.15).
///
/// Requirement: R-046
/// Requirement: R-059
/// Requirement: R-107
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_number_names_a_group_state_of_the_epoch_of_the_key() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_epochs.rs::a_number_names_a_group_state_of_the_epoch_of_the_key";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let AheadOfItsState { mut world, captured, group, member, sender, number } = ahead_of_its_state(TEST, suite)?;
        for (receiver, type_name, requirement) in [
            (&group.host, "SetupPacketContent", "R-046"),
            (&member, "LinePacketContent", "R-059"),
            (&member, "DisplayNamePacketContent", "R-107"),
        ] {
            let packet = sealed(
                &mut world,
                &captured,
                &sender,
                &receiver.reference,
                Content::honest(type_name, json::object([("group_state_number", Value::Number(i128::from(number)))])),
            )?;
            let expected = format!(
                "a device that holds no group state of its epoch discards {type_name} sealed under the keys of that \
                 epoch with the number of the group state it holds: CPB_STATUS_DISCARDED, the log names \
                 CPB_CHECK_GROUP_STATE_NUMBER or CPB_CHECK_EPOCH, nothing sent, stored or reported"
            );
            let requirements = [requirement];
            let claim = discard_claim(TEST, &requirements, "format 6.5, 9.5, 9.13, 9.15; api.md A.5", &expected);
            let mark = world.mark();
            let address = &sender.address;
            let checks = &OF_ANOTHER_GROUP_STATE;
            let discarded = discards_naming_one_of(&mut world, claim, receiver.device, address, packet, checks)?;
            if !(discarded && was_opened(&world, receiver.device, mark)) {
                failed.push(format!("{suite:?}: {type_name} of the epoch before, discarded {discarded}"));
            }
        }
        rename_group(&mut world, TEST, &group, NAME_IN_THE_NEW_EPOCH)?;
        let content = Content::honest("SetupPacketContent", json::object([]));
        let setup = sealed(&mut world, &captured, &sender, &group.host.reference, content)?;
        let host = Participant::Device(group.host.device);
        let mark = world.mark();
        world.inject(host, &sender.address, setup)?;
        let is_taken = reported(&world, host, mark, cpb_event_kind::CPB_EVENT_TRANSFER_OPENED);
        let expected = "once the host holds a group state of its epoch it takes a setup packet that names it: \
                        CPB_EVENT_TRANSFER_OPENED";
        let observed = event_kinds(&world, host, mark);
        let claim = required(TEST, &["R-046"], "format 9.5", expected);
        if record(&world, claim, &observed, is_taken)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A captured group member asks for the group state in the epoch after that of the group state the host
/// holds: the host discards the state request, for no owner key update leads back, and sends nothing. Once it
/// holds a group state of the epoch it answers every state request with a group state update packet, and gives
/// back the number the request names, whether it is that of its own group state or another (format 9.7,
/// 9.11).
///
/// Requirement: R-091
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_leaves_a_state_request_of_a_later_epoch_unanswered() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/captured_epochs.rs::a_host_leaves_a_state_request_of_a_later_epoch_unanswered";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let AheadOfItsState { mut world, captured, group, sender, .. } = ahead_of_its_state(TEST, suite)?;
        let host = group.host.device;
        let content = Content::honest("StateRequestPacketContent", json::object([]));
        let request = sealed(&mut world, &captured, &sender, &group.host.reference, content)?;
        let expected = "a host whose group state is of an earlier epoch than the key discards a state request packet: \
                        CPB_STATUS_DISCARDED, nothing sent, stored or reported";
        let claim = discard_claim(TEST, &["R-091"], "format 9.11", expected);
        let mark = world.mark();
        let discarded = discards_naming_one_of(&mut world, claim, host, &sender.address, request, &[])?;
        if !(discarded && was_opened(&world, host, mark)) {
            failed.push(format!("{suite:?}: the state request of a later epoch, discarded {discarded}"));
        }
        let mark = world.mark();
        rename_group(&mut world, TEST, &group, NAME_IN_THE_NEW_EPOCH)?;
        step(
            &world,
            TEST,
            "format 9.6, 9.7, 9.11",
            "the group member takes from the host the first group state of the epoch both are in",
            &steps_since(&world, &sender, mark),
            took_step(&world, &sender, mark, "group_state_taken"),
        )?;
        let held = state_of(&mut world, host)?.group_state_number;
        for number in [held, held.saturating_add(ANOTHER_NUMBER)] {
            let changes = json::object([("group_state_number", Value::Number(i128::from(number)))]);
            let content = Content::honest("StateRequestPacketContent", changes);
            let request = sealed(&mut world, &captured, &sender, &group.host.reference, content)?;
            let mark = world.mark();
            world.inject(Participant::Device(host), &sender.address, request)?;
            settle_network(&mut world, TEST)?;
            let given_back = numbers_given_back(&world, &sender, mark)?;
            let expected = "the host answers a state request packet with one group state update packet that gives back \
                            the number the request names, without comparing it with its own";
            let claim = required(TEST, &[], "format 9.7, 9.11", expected);
            let observed = format!("the host holds {held}, the request names {number}; given back {given_back:?}");
            if record(&world, claim, &observed, given_back == [i128::from(number)])? == Outcome::Failed {
                failed.push(format!("{suite:?}: {observed}"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The numbers in the group state update packets that came to a captured device since `mark`.
fn numbers_given_back(world: &World, device: &CapturedDevice, mark: usize) -> Result<Vec<i128>, Failure> {
    let mut numbers = Vec::new();
    for text in world.captured_events_since(device.position, mark) {
        let event = json::parse(text).map_err(|error| format!("a step of the captured device: {error:?}"))?;
        if let Some(Value::Number(number)) = event.get("names_number") {
            numbers.push(*number);
        }
    }
    Ok(numbers)
}

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A `HostLine` with as many owner key updates as a message may hold, `max_epoch` of them, and one with one more
//! (format 2.4, 3.5, 7.4). The list of the first has a length that its field allows, and the group member reads it
//! link after link until one does not follow the one before it; the list of the second is malformed.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use core::cell::Cell;

use cpb_conformance::group::{group_with_members, reported, settle_network, step_ok};
use cpb_conformance::manage::{Change, approve, update_owner_key_in_flight};
use cpb_conformance::observe::{MESSAGE_HEADER_LENGTH, deliver_holding, required};
use cpb_conformance::runs::member_at;
use cpb_conformance::states::{message_kind, snapshot};
use cpb_conformance::{Failure, fail_if_any, life_cycle_suite, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{CPB_MAX_EPOCH, cpb_check, cpb_event_kind, cpb_message_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4D4F_5354_5550_4441;
const ONE_MEMBER: usize = 1;
/// The name of the group in the group state that the member did not hear of.
const LATER_NAME: &[u8] = b"later name";
/// Where the 4-byte `length` is in the header of a message, and of an update inside it (format 3.1).
const LENGTH_OFFSET: usize = 3;
/// The bytes of the length of the list of owner key updates, which stands right after the header (format 7.4).
const LIST_LENGTH: usize = 4;
/// The bytes of a part that the member is given.
const PART_LENGTH: usize = 0x4000;

/// The number that the four bytes of `bytes` at `offset` hold.
fn number_at(bytes: &[u8], offset: usize) -> Option<usize> {
    let field = bytes.get(offset..offset.checked_add(LIST_LENGTH)?)?;
    usize::try_from(u32::from_be_bytes(field.try_into().ok()?)).ok()
}

/// A copy of a `HostLine` with one owner key update, in which that update stands `count` times.
fn with_updates(host_line: &[u8], count: usize) -> Option<Vec<u8>> {
    const FIRST: usize = MESSAGE_HEADER_LENGTH + LIST_LENGTH;
    let end = FIRST.checked_add(number_at(host_line, MESSAGE_HEADER_LENGTH)?)?;
    let (update, rest) = (host_line.get(FIRST..end)?, host_line.get(end..)?);
    // The list holds this one update and nothing after it.
    if number_at(update, LENGTH_OFFSET)?.checked_add(MESSAGE_HEADER_LENGTH)? != update.len() {
        return None;
    }
    let list = update.len().checked_mul(count)?;
    let length = LIST_LENGTH.checked_add(list)?.checked_add(rest.len())?;
    let mut bytes = host_line.get(..LENGTH_OFFSET)?.to_vec();
    bytes.extend(u32::try_from(length).ok()?.to_be_bytes());
    bytes.extend(u32::try_from(list).ok()?.to_be_bytes());
    bytes.extend(update.repeat(count));
    bytes.extend(rest);
    Some(bytes)
}

/// The `HostLine` with which the host answers `member`, which has missed an owner key update; it does not reach it.
fn held_host_line(world: &mut World, test: &str) -> Result<(usize, Envelope), Failure> {
    let group = group_with_members(world, test, life_cycle_suite(), ONE_MEMBER)?;
    let member = member_at(&group, 0)?.device;
    world.isolated.push(Participant::Device(member));
    update_owner_key_in_flight(world, test, &group)?;
    settle_network(world, test)?;
    approve(world, test, &group, &[Change::GroupName(LATER_NAME)])?;
    world.isolated.clear();
    let call = world.start_session(member)?;
    step_ok(world, test, "api.md 3.1, 4.3", call)?;
    // From the HostLine on nothing reaches the member: it asks for nothing else and stays in its epoch.
    let is_sent = Cell::new(false);
    let is_held = |envelope: &Envelope| {
        let is_host_line = message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_HOST_LINE);
        is_sent.set(is_sent.get() || is_host_line);
        is_sent.get()
    };
    let host_line = deliver_holding(world, is_held)?.into_iter().next().ok_or("the host sent no HostLine")?;
    Ok((member, host_line))
}

/// A group member is given the `HostLine` with its update as often as a message may hold updates, and once more often:
/// it discards the first at the second update, which does not begin where the first ends, and the second for the length
/// of its list. Neither changes it, and it takes the `HostLine` that the host made.
///
/// Requirement: R-006
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_list_of_updates_is_as_long_as_there_are_epochs_and_no_longer() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/most_owner_key_updates.rs::\
                        a_list_of_updates_is_as_long_as_there_are_epochs_and_no_longer";
    let mut world = World::new(SEED);
    let (member, host_line) = held_host_line(&mut world, TEST)?;
    let participant = Participant::Device(member);
    let most = usize::try_from(CPB_MAX_EPOCH).unwrap_or(usize::MAX);
    let mut failed = Vec::new();
    for (count, check) in [(most, cpb_check::CPB_CHECK_EPOCH), (most.saturating_add(1), cpb_check::CPB_CHECK_MALFORMED)]
    {
        let bytes = with_updates(&host_line.bytes, count).ok_or("the HostLine does not hold one update")?;
        let (before, mark, now) = (snapshot(&mut world, member)?, world.mark(), world.now);
        let device = world.devices.get_mut(member).ok_or("no such device")?;
        let call = device.receive(now, &host_line.from_address, &bytes, PART_LENGTH)?;
        world.settle(participant)?;
        let checks: Vec<_> = world.logs_since(participant, mark).iter().map(|log| log.check).collect();
        let unchanged = snapshot(&mut world, member)? == before;
        let observed = format!("{count} updates: {:?}, checks {checks:?}, unchanged {unchanged}", call.status);
        let claim = required(
            TEST,
            &["R-006"],
            "format 2.4, 3.5, 6.5, 7.4",
            "a group member discards a HostLine whose list holds the same owner key update max_epoch times for the \
             epoch from which the second one leads, and one whose list is one longer as malformed; it stays as it was",
        );
        let held = call.status == cpb_status::CPB_STATUS_DISCARDED && checks == [check] && unchanged;
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    let mark = world.mark();
    let call = world.inject(participant, &host_line.from_address, host_line.bytes)?;
    step_ok(&world, TEST, "api.md 4.1", call)?;
    settle_network(&mut world, TEST)?;
    if !reported(&world, participant, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED) {
        failed.push("the member did not take the HostLine of the host after them".to_owned());
    }
    fail_if_any(TEST, SEED, &failed)
}

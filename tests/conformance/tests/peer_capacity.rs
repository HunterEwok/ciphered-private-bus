// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The stated limit of the sessions a core holds at once (`cpb_core_limits.max_peers`; format 7.5,
//! 9.5): a core whose table of sessions is full takes no new announcement, and it keeps the
//! sessions it holds until they end. The memory of boot counts has a limit too, which the implementation
//! chooses: a core without room for one more begins a new session. The tests check that a stated limit holds; the measurements
//! on which the limits of memory and time are stated are made on the devices and are outside these
//! tests.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{Captured, CapturedDevice, Content, bytes_of, join, sealed, supported_suites};
use cpb_conformance::catalog::remove_member;
use cpb_conformance::group::{
    Group, Member, admit_held_devices, bootstrap_with_host_code, event_kinds, hosted_group, new_device_with, reported,
    settle_network, state_of, step,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::manage::{Change, approve};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, record, skip};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::results::Outcome;
use cpb_simulator::{DeviceConfig, Participant, World};
use cpb_sys::{cpb_check, cpb_event_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x5045_4552_5331;
/// Room for the sessions of the host and of one other device.
const HOST_AND_ONE_OTHER: u32 = 2;
/// The display name the group member with little room proposes.
const MEMBER_NAME: &[u8] = b"member with room for one other";
/// The sessions a member begins when it has no room to remember one more boot count.
const ONE_NEW_SESSION: u32 = 1;
/// The number of the transfer the first other member opens.
const FIRST_TRANSFER: i128 = 1;

/// Whether `device` reported, since `mark`, that it now holds a session of the device `reference`.
fn holds_session_of(world: &World, device: usize, mark: usize, reference: &[u8]) -> bool {
    world.events_since(Participant::Device(device), mark).iter().any(|event| {
        event.kind == cpb_event_kind::CPB_EVENT_PEER_SESSION_STARTED
            && matches!(&event.detail, EventDetail::Device { device, .. } if device == reference)
    })
}

/// A group member whose limits give room for the sessions of the host and of one other device
/// takes the session of the first other member that announces one; the second other member's
/// announcement finds the table full: the member takes none of it and logs `CPB_CHECK_CAPACITY`.
/// It keeps the session it holds: a setup packet of the first other member opens a transfer.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_full_table_of_sessions_takes_no_new_one_and_keeps_those_it_holds() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/peer_capacity.rs::a_full_table_of_sessions_takes_no_new_one_and_keeps_those_it_holds";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = hosted_group(&mut world, TEST, suite)?;
        let mut config = DeviceConfig::new(suite);
        config.limits.max_peers = HOST_AND_ONE_OTHER;
        let member = new_device_with(&mut world, TEST, "member", config)?;
        bootstrap_with_host_code(&mut world, TEST, &group, member, MEMBER_NAME)?;
        let admitted = admit_held_devices(&mut world, TEST, &mut group)?;
        let reference = admitted.first().map(|added| added.reference.clone()).ok_or("the member was not admitted")?;
        let mark = world.mark();
        let first = join(&mut world, TEST, &captured, &mut group, "first other member")?;
        captured.command(&mut world, &first, "start_session", [])?;
        settle_network(&mut world, TEST)?;
        let second_mark = world.mark();
        let second = join(&mut world, TEST, &captured, &mut group, "second other member")?;
        captured.command(&mut world, &second, "start_session", [])?;
        settle_network(&mut world, TEST)?;
        let took_first = holds_session_of(&world, member, mark, &first.reference);
        let took_second = holds_session_of(&world, member, mark, &second.reference);
        let full = world
            .logs_since(Participant::Device(member), second_mark)
            .iter()
            .any(|log| log.check == cpb_check::CPB_CHECK_CAPACITY);
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "api.md cpb_core_limits.max_peers; format 7.5; the measurements behind the limits are \
                      outside these tests",
            expected: "a group member whose cpb_core_limits.max_peers gives room for the host and one other device \
                       takes the session of the first other member, takes none of the second and logs \
                       CPB_CHECK_CAPACITY for it",
            strength: Strength::Required,
        };
        let observed = format!(
            "took the first: {took_first}; took the second: {took_second}; CPB_CHECK_CAPACITY logged: {full}; \
             events: {}",
            event_kinds(&world, Participant::Device(member), mark)
        );
        if record(&world, claim, &observed, took_first && !took_second && full)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
        let changes = json::object([("transfer_number", Value::Number(FIRST_TRANSFER))]);
        let setup = sealed(&mut world, &captured, &first, &reference, Content::honest("SetupPacketContent", changes))?;
        let mark = world.mark();
        world.inject(Participant::Device(member), &first.address, setup)?;
        settle_network(&mut world, TEST)?;
        let opened = reported(&world, Participant::Device(member), mark, cpb_event_kind::CPB_EVENT_TRANSFER_OPENED);
        let claim = Claim {
            expected: "the group member keeps the session it holds while its table is full: a setup packet of the \
                       first other member opens a transfer (CPB_EVENT_TRANSFER_OPENED)",
            ..claim
        };
        let observed = format!("events: {}", event_kinds(&world, Participant::Device(member), mark));
        if record(&world, claim, &observed, opened)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member with room for the sessions of the host and of one other device meets one other member
/// after another. Before the next one joins, the group owner parts the two by their permissions, so that
/// the member holds the session no more, and then leaves the other out: the member holds at most two
/// sessions but remembers the boot count of each key it met. It has room for two keys at least. When
/// it has none for one more, it discards the announcement and begins a new session, in which it takes
/// that member's session; it never holds the session without a trace of what it forgot (format 7.5).
///
/// Requirement: R-093
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn no_room_for_one_more_boot_count_begins_a_new_session() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/peer_capacity.rs::no_room_for_one_more_boot_count_begins_a_new_session";
    /// The other members the member meets; how many keys a device remembers is the implementation's choice.
    const KEYS_TRIED: usize = 16;
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = hosted_group(&mut world, TEST, suite)?;
        let mut config = DeviceConfig::new(suite);
        config.limits.max_peers = HOST_AND_ONE_OTHER;
        let member = new_device_with(&mut world, TEST, "member", config)?;
        bootstrap_with_host_code(&mut world, TEST, &group, member, MEMBER_NAME)?;
        let admitted = admit_held_devices(&mut world, TEST, &mut group)?;
        let member = admitted.first().cloned().ok_or("the member was not admitted")?;
        let participant = Participant::Device(member.device);
        let mut lacked_room = false;
        for met in 1..=KEYS_TRIED {
            let before = state_of(&mut world, member.device)?;
            let mark = world.mark();
            let other = join(&mut world, TEST, &captured, &mut group, "other member")?;
            // The announcement it made as it joined may name a group state the member did not hold yet.
            captured.command(&mut world, &other, "start_session", [])?;
            settle_network(&mut world, TEST)?;
            let after = state_of(&mut world, member.device)?;
            let sessions_begun = after.boot_count.saturating_sub(before.boot_count);
            let took = holds_session_of(&world, member.device, mark, &other.reference);
            let discarded: Vec<_> = world
                .logs_since(participant, mark)
                .iter()
                .filter(|log| log.status == cpb_status::CPB_STATUS_DISCARDED)
                .map(|log| (log.check, log.message_kind, log.packet_kind))
                .collect();
            lacked_room = sessions_begun > 0;
            let claim = Claim {
                test: TEST,
                requirements: &["R-093"],
                section: "format 7.1, 7.5; api.md cpb_core_limits.max_peers",
                expected: "a group member with room for the sessions of the host and of one other device takes the \
                           session of one other member after another, each parted from it by the permissions before \
                           the next one joins: in the session it is in, or, if it has no room to remember one more \
                           device key, by discarding the announcement and beginning one new session; there is room \
                           for the first",
                strength: Strength::Required,
            };
            let observed = format!(
                "{suite:?}: other member {met}: session taken {took}; sessions the member began {sessions_begun}; \
                 sessions of others it held before {}, after {}; what it discarded, by check, message and packet \
                 {discarded:?}; events: {}",
                before.peer_count,
                after.peer_count,
                event_kinds(&world, participant, mark)
            );
            let held = took
                && match sessions_begun {
                    0 => true,
                    ONE_NEW_SESSION => met > 1 && !discarded.is_empty(),
                    _ => false,
                };
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
            if lacked_room {
                break;
            }
            part(&mut world, TEST, &group, &captured, &member, &other)?;
            let left_out = group.captured.first().cloned().ok_or("the group has no captured member")?;
            remove_member(&mut world, TEST, &mut group, &left_out)?;
        }
        if !lacked_room {
            skip(
                SEED,
                TEST,
                "format 7.5",
                "a group member that has no room to remember one more device key",
                &format!("{suite:?}: it remembers the boot counts of more than {KEYS_TRIED} other members"),
            )?;
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner approves a group state in which neither the group member nor the captured one may send
/// to the other. The captured one shows the member its line in it, and the member holds its session no more.
fn part(
    world: &mut World,
    test: &str,
    group: &Group,
    captured: &Captured,
    member: &Member,
    other: &CapturedDevice,
) -> Result<(), Failure> {
    let changes = [(&member.reference, &other.reference), (&other.reference, &member.reference)]
        .map(|(sender, receiver)| Change::Permission { sender, receiver, allowed: false });
    approve(world, test, group, &changes)?;
    let announcement = bytes_of(&captured.command(world, other, "announcement", [])?, "bytes")?;
    world.inject(Participant::Device(member.device), &other.address, announcement)?;
    settle_network(world, test)?;
    let device = world.devices.get_mut(member.device).ok_or("no such device")?;
    let held = device.peer_named(&other.reference)?.map(|peer| peer.boot_count);
    step(
        world,
        test,
        "format 7.2, 7.5; api.md cpb_peer_state",
        "a group member holds no session of another once the group state it holds no longer links the two",
        &format!("boot count of the session held {held:?}"),
        held.is_none(),
    )
}

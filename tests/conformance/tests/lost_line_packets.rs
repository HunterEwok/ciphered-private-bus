// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The line packets between two group members are lost, all of them. Each still has the line of the other from the
//! announcement that carries it (format 7.5), and that is enough for a setup packet: a receiver takes it once it
//! holds the line of the sender in its group state, wherever it has it from (format 9.5, 9.13).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::supported_suites;
use cpb_conformance::group::{Group, Member, group_with_members, settle_network, state_of, step, step_ok};
use cpb_conformance::manage::{Change, approve_in_flight};
use cpb_conformance::observe::{deliver_holding, required};
use cpb_conformance::runs::{member_at, transfer_goes_through};
use cpb_conformance::states::message_kind;
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::interface::Destination;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_cipher_suite, cpb_message_kind};

/// The seed of every run in this file.
const SEED: u64 = 0x4C49_4E45_4C4F_5354;
/// The two group members that send transfers to each other.
const TWO_MEMBERS: usize = 2;
/// Their positions among the members of the group.
const FIRST_MEMBER: usize = 0;
const SECOND_MEMBER: usize = 1;
/// The display name of the group in the group state both take.
const NEW_GROUP_NAME: &[u8] = b"group with another name";

/// After what the two members show each other their lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shown {
    /// One of them begins a new session: each has the line of the other from the answers.
    InANewSession,
    /// Both take a later group state before the announcement of the other with its line in it comes.
    InALaterGroupState,
}

/// Whether `envelope` is a packet from one of the two members to the other.
fn is_packet_between(envelope: &Envelope, one: &Member, other: &Member) -> bool {
    let goes = |sender: &Member, receiver: &Member| {
        envelope.from == Participant::Device(sender.device)
            && matches!(&envelope.destination, Destination::Device { key_reference, .. }
                if *key_reference == receiver.reference)
    };
    message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_PACKET)
        && (goes(one, other) || goes(other, one))
}

/// Whether `envelope` is an announcement with a line that one of the two members sent.
fn shows_a_line(envelope: &Envelope, one: &Member, other: &Member) -> bool {
    [one, other].iter().any(|member| envelope.from == Participant::Device(member.device))
        && message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE)
}

/// Brings about what `shown` says, with every packet between the two members lost. Gives how many were.
fn lines_shown_without_packets(
    world: &mut World,
    test: &str,
    shown: Shown,
    group: &Group,
    (one, other): (&Member, &Member),
) -> Result<usize, Failure> {
    let mut lost = 0_usize;
    match shown {
        Shown::InANewSession => {
            let call = world.start_session(one.device)?;
            step_ok(world, test, "api.md 3.1, 4.3", call)?;
        }
        Shown::InALaterGroupState => {
            approve_in_flight(world, test, group, &[Change::GroupName(NEW_GROUP_NAME)])?;
            let held = deliver_holding(world, |envelope| {
                is_packet_between(envelope, one, other) || shows_a_line(envelope, one, other)
            })?;
            let mut states = Vec::new();
            for device in [group.host.device, one.device, other.device] {
                let state = state_of(world, device)?;
                states.push((state.epoch, state.group_state_number));
            }
            step(
                world,
                test,
                "format 9.7",
                "both group members take the group state of their host",
                &format!("epoch and group state number of the host and the two: {states:?}"),
                states.windows(TWO_MEMBERS).all(|pair| pair.first() == pair.last()),
            )?;
            for envelope in held {
                if is_packet_between(&envelope, one, other) {
                    lost = lost.saturating_add(1);
                    continue;
                }
                for recipient in world.recipients(&envelope) {
                    let _ = world.deliver_to(&envelope, recipient)?;
                }
            }
        }
    }
    let dropped = deliver_holding(world, |envelope| is_packet_between(envelope, one, other))?;
    Ok(lost.saturating_add(dropped.len()))
}

/// The two members show each other their lines as `shown` says, and each then sends the other a transfer.
fn transfers_without_line_packets(
    world: &mut World,
    test: &str,
    suite: cpb_cipher_suite,
    shown: Shown,
) -> Result<(), Failure> {
    let group = group_with_members(world, test, suite, TWO_MEMBERS)?;
    let (one, other) = (member_at(&group, FIRST_MEMBER)?, member_at(&group, SECOND_MEMBER)?);
    settle_network(world, test)?;
    let mark = world.mark();
    let lost = lines_shown_without_packets(world, test, shown, &group, (&one, &other))?;
    let announced = |member: &Member| {
        world
            .sent_since(Participant::Device(member.device), mark)
            .iter()
            .filter(|envelope| shows_a_line(envelope, member, member))
            .count()
    };
    let (by_one, by_other) = (announced(&one), announced(&other));
    step(
        world,
        test,
        "format 7.2, 7.5, 9.13",
        "each of the two group members sends its line in an AnnouncementWithLine and in a line packet",
        &format!("announcements with a line {by_one} and {by_other}; packets between the two lost {lost}"),
        by_one > 0 && by_other > 0 && lost > 0,
    )?;
    for (sender, receiver) in [(&one, &other), (&other, &one)] {
        transfer_goes_through(world, test, "format 7.5, 9.5, 9.13", sender, receiver)?;
    }
    Ok(())
}

/// Every packet between two group members is lost while they show each other their lines: after a new session of
/// one of them, and after both have taken a later group state. A transfer of each then reaches the other whole.
///
/// Requirement: R-061
/// Requirement: T-016
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_setup_packet_is_taken_with_the_line_of_an_announcement() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/lost_line_packets.rs::a_setup_packet_is_taken_with_the_line_of_an_announcement";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for shown in [Shown::InANewSession, Shown::InALaterGroupState] {
            let mut world = World::new(SEED);
            let outcome = transfers_without_line_packets(&mut world, TEST, suite, shown);
            let claim = required(
                TEST,
                &["R-061", "T-016"],
                "format 7.5, 9.5, 9.13",
                "two group members of which each has the line of the other from an AnnouncementWithLine alone, since \
                 every line packet between them was lost, open transfers to each other, and each takes that of the \
                 other whole",
            );
            let observed = match &outcome {
                Ok(()) => format!("{suite:?}, {shown:?}: both transfers taken"),
                Err(failure) => format!("{suite:?}, {shown:?}: {failure:?}"),
            };
            record(&world, claim, &observed, outcome.is_ok())?;
            if outcome.is_err() {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

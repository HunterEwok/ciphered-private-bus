// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The checks every receiver makes on a message in the clear (format 3.2, 3.3, 3.5, 12), tried on a
//! real session announcement of the host that a group member would take: each changed copy is
//! discarded at the check it fails, named in the log record, with nothing sent and nothing changed;
//! the unchanged announcement is then taken. An older announcement of a session the receiver holds
//! is answered with the newer one (format 7.3, 7.5).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{begin_member_sessions, event_kinds, group_with_members, settle_network, step_ok};
use cpb_conformance::observe::{reported_kind, require_suites, required, sent_by_device, supported_suites};
use cpb_conformance::states::{message_kind, snapshot};
use cpb_conformance::{Failure, check, record};
use cpb_simulator::interface::Destination;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_check, cpb_event_kind, cpb_message_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4D45_5353_4147_4521;

const SESSION_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT;

/// Where `major_version` is in the header (format 3.1).
const MAJOR_VERSION_OFFSET: usize = 0;
/// Where the message kind is in the header.
const KIND_OFFSET: usize = 2;
/// Where the 4-byte `length` is in the header.
const LENGTH_OFFSET: usize = 3;
/// The bytes of the header: the delivered length of a message is this plus `length` (format 12).
const HEADER_LENGTH: usize = 7;
/// A message kind the format reserves (format 3.1).
const RESERVED_KIND: u8 = 0x15;
/// Where the 2-byte `epoch` of a session announcement is, right after the header (format 7.1).
const EPOCH_OFFSET: usize = HEADER_LENGTH;
/// The bytes of `epoch`.
const EPOCH_LENGTH: usize = 2;
/// A byte added to a message.
const EXTRA_BYTE: u8 = 0;
/// The bit flipped in the last byte, which is part of the signature (format 3.3).
const LAST_BIT: u8 = 1;

/// A copy of `bytes` whose `length` field says `length`.
fn with_length(bytes: &[u8], length: usize) -> Option<Vec<u8>> {
    let field = u32::try_from(length).ok()?.to_be_bytes();
    let mut changed = bytes.to_vec();
    changed.get_mut(LENGTH_OFFSET..HEADER_LENGTH)?.copy_from_slice(&field);
    Some(changed)
}

/// A copy of a session announcement whose `epoch` is one above the one it was signed in.
fn with_next_epoch(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut changed = bytes.to_vec();
    let field = changed.get_mut(EPOCH_OFFSET..EPOCH_OFFSET.checked_add(EPOCH_LENGTH)?)?;
    let epoch = u16::from_be_bytes([*field.first()?, *field.get(1)?]);
    field.copy_from_slice(&epoch.wrapping_add(1).to_be_bytes());
    Some(changed)
}

/// A copy of `bytes` with the byte at `offset` changed by `change`.
fn with_byte(bytes: &[u8], offset: usize, change: impl Fn(u8) -> u8) -> Option<Vec<u8>> {
    let mut changed = bytes.to_vec();
    let byte = changed.get_mut(offset)?;
    *byte = change(*byte);
    Some(changed)
}

/// One change to a message: what the test does, the requirements, the section, and the check the
/// receiver names when it discards the copy.
struct Change {
    what: &'static str,
    requirements: &'static [&'static str],
    section: &'static str,
    check: cpb_check,
    bytes: Option<Vec<u8>>,
}

fn changes(bytes: &[u8]) -> Vec<Change> {
    let declared = bytes.len().saturating_sub(HEADER_LENGTH);
    let mut longer = bytes.to_vec();
    longer.push(EXTRA_BYTE);
    let shorter = bytes.get(..bytes.len().saturating_sub(1)).map(<[u8]>::to_vec);
    vec![
        Change {
            what: "major_version one above the receiver's",
            requirements: &["R-001", "R-008"],
            section: "format 3.2, 3.6",
            check: cpb_check::CPB_CHECK_MAJOR_VERSION,
            bytes: with_byte(bytes, MAJOR_VERSION_OFFSET, |byte| byte.wrapping_add(1)),
        },
        Change {
            what: "a reserved message kind",
            requirements: &["R-008"],
            section: "format 3.1, 3.5",
            check: cpb_check::CPB_CHECK_UNKNOWN_KIND,
            bytes: with_byte(bytes, KIND_OFFSET, |_| RESERVED_KIND),
        },
        Change {
            what: "one byte more delivered than 7 + length",
            requirements: &["R-068", "R-008"],
            section: "format 3.5, 12",
            check: cpb_check::CPB_CHECK_LENGTH,
            bytes: Some(longer.clone()),
        },
        Change {
            what: "one byte less delivered than 7 + length: a length field larger than what was delivered",
            requirements: &["R-068", "R-008"],
            section: "format 3.5, 12",
            check: cpb_check::CPB_CHECK_LENGTH,
            bytes: shorter,
        },
        Change {
            what: "the same minor_version, one byte beyond the last field, length counting it",
            requirements: &["R-002", "R-008"],
            section: "format 3.3, 3.5",
            check: cpb_check::CPB_CHECK_MALFORMED,
            bytes: with_length(&longer, declared.saturating_add(1)),
        },
        Change {
            what: "an epoch one above the receiver's, whose Group it does not keep",
            requirements: &["R-023", "R-008"],
            section: "format 7.1",
            check: cpb_check::CPB_CHECK_EPOCH,
            bytes: with_next_epoch(bytes),
        },
        Change {
            what: "one bit of the signature flipped",
            requirements: &["R-007", "R-008"],
            section: "format 3.4, 3.5",
            check: cpb_check::CPB_CHECK_SIGNATURE,
            bytes: with_byte(bytes, bytes.len().saturating_sub(1), |byte| byte ^ LAST_BIT),
        },
    ]
}

/// A group member is given changed copies of the host's session announcement of a new session,
/// then the announcement itself: each copy is discarded at the check it fails, which the log record
/// names, and the device sends nothing and changes nothing; the announcement is taken.
///
/// Requirement: R-001
/// Requirement: R-002
/// Requirement: R-007
/// Requirement: R-008
/// Requirement: R-068
/// Requirement: R-034
/// Requirement: R-023
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_changed_message_is_discarded_by_the_check_it_fails() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/message_checks.rs::a_changed_message_is_discarded_by_the_check_it_fails";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 1)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let mark = world.mark();
        let call = world.start_session(group.host.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        let in_flight = world.take_in_flight();
        let announcement = world
            .sent_since(Participant::Device(group.host.device), mark)
            .into_iter()
            .rfind(|envelope| message_kind(&envelope.bytes) == Some(SESSION_ANNOUNCEMENT))
            .cloned()
            .ok_or("the host announced no new session")?;
        for change in changes(&announcement.bytes) {
            if !discarded_at(&mut world, TEST, member.device, &announcement, change)? {
                failed.push(format!("{suite:?}"));
            }
        }
        let mark = world.mark();
        let _ = world.inject(Participant::Device(member.device), &announcement.from_address, announcement.bytes)?;
        for envelope in in_flight.iter().filter(|envelope| envelope.destination != Destination::AllDevices) {
            world.deliver_to(envelope, Participant::Device(member.device))?;
        }
        settle_network(&mut world, TEST)?;
        check(
            &world,
            required(
                TEST,
                &["R-007"],
                "format 7.1, 7.5",
                "the unchanged announcement of the host's new session is taken: CPB_EVENT_PEER_SESSION_STARTED",
            ),
            &event_kinds(&world, Participant::Device(member.device), mark),
            reported_kind(&world, member.device, mark, cpb_event_kind::CPB_EVENT_PEER_SESSION_STARTED),
        )?;
    }
    cpb_conformance::fail_if_any(TEST, SEED, &failed)
}

fn discarded_at(
    world: &mut World,
    test: &str,
    device: usize,
    original: &Envelope,
    change: Change,
) -> Result<bool, Failure> {
    let expected = format!(
        "a group member discards the host's session announcement with {}: {:?}, the log record names {:?}, it \
         sends nothing and changes nothing",
        change.what,
        cpb_status::CPB_STATUS_DISCARDED,
        change.check
    );
    let Some(bytes) = change.bytes else {
        return Err(Failure::from(format!("{test}: the change \"{}\" could not be made", change.what)));
    };
    let participant = Participant::Device(device);
    let before = snapshot(world, device)?;
    let mark = world.mark();
    let call = world.inject(participant, &original.from_address, bytes)?;
    let after = snapshot(world, device)?;
    let sent = world.sent_since(participant, mark).len();
    let checks: Vec<cpb_check> = world.logs_since(participant, mark).iter().map(|log| log.check).collect();
    let held = call.status == cpb_status::CPB_STATUS_DISCARDED
        && sent == 0
        && world.events_since(participant, mark).is_empty()
        && before == after
        && checks.contains(&change.check);
    let observed = format!(
        "{:?}; sent {sent}; events: {}; checks logged {checks:?}; unchanged: {}",
        call.status,
        event_kinds(world, participant, mark),
        before == after
    );
    let claim = required(test, change.requirements, change.section, &expected);
    record(world, claim, &observed, held)?;
    Ok(held)
}

/// A group member holds the host's session; given an announcement of an earlier session of the
/// host again, it does not take it, and sends the host the announcement it holds, as it is, and
/// nothing else; it reports no event and its snapshot and records stay as they were.
///
/// Requirement: F-017
/// Requirement: R-033
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_older_announcement_is_answered_with_the_newer_one() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/message_checks.rs::an_older_announcement_is_answered_with_the_newer_one";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 1)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let host = group.host.device;
        let call = world.start_session(host)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        let older = sent_by_device(&world, host, SESSION_ANNOUNCEMENT).pop().ok_or("the host announced no session")?;
        let call = world.start_session(host)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        let newer = sent_by_device(&world, host, SESSION_ANNOUNCEMENT).pop().ok_or("the host announced no session")?;
        let participant = Participant::Device(member.device);
        let before = snapshot(&mut world, member.device)?;
        let mark = world.mark();
        let _ = world.inject(participant, &older.from_address, older.bytes.clone())?;
        let after = snapshot(&mut world, member.device)?;
        let answers: Vec<Envelope> = world.sent_since(participant, mark).into_iter().cloned().collect();
        let only_the_newer = matches!(answers.as_slice(), [answer] if answer.bytes == newer.bytes);
        let no_event = world.events_since(participant, mark).is_empty();
        check(
            &world,
            required(
                TEST,
                &["F-017", "R-033"],
                "format 7.3, 7.5",
                "a group member given an announcement of the host with a lower boot_count than the one it holds does \
                 not take it: it sends exactly one message, the announcement it holds, byte for byte, reports no \
                 event, and its snapshot and records stay as they were",
            ),
            &format!(
                "sent {} messages, exactly the held announcement: {only_the_newer}; events: {}; snapshot and records \
                 unchanged: {}",
                answers.len(),
                event_kinds(&world, participant, mark),
                before == after
            ),
            older.bytes != newer.bytes && only_the_newer && no_event && before == after,
        )?;
    }
    Ok(())
}

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the device's own session (format 7.1, 7.5; `api.md` 4.2, 5.1, 5.4): the
//! announcement a group member and the host make once the record of the boot count is confirmed,
//! the signature asked of the application for a device key held outside, and the end of the session
//! at its lifetime.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::events::{EVENT_KIND_GROUP_DISPLAY_NAMES, EVENT_KIND_SESSION_STARTED, EVENT_KIND_STOPPED, Event};
use super::names::{KeyLocation, LogLevel, Role, Rule, StopReason};
use super::session::{MILLISECONDS_PER_SECOND, PURPOSE_SESSION_ANNOUNCEMENT, SIGNING_KEY_DEVICE};
use super::transmit::Destination;
use super::unit_group_support::*;
use super::unit_pipes_support::{fill_events, fill_records, is_without_session};
use super::unit_session_support::*;
use super::unit_support::*;
use crate::codec::{
    Announcement, AnyMessage, CipherSuite, Element, LineIndex, MessageKind, Number, RefHashInput, RefHashValue,
    SessionAnnouncement, label,
};
use crate::crypto::schedule::ref_hash;
use crate::crypto::{Signer, suite_crypto};
use crate::signed::verify_signed;
use crate::status::Status;

/// Devices of the test group: the device under test, another member and the host.
const MEMBERS: usize = 3;
/// The line of the group member under test.
const MEMBER_INDEX: LineIndex = LineIndex::FIRST;
/// The line of the host.
const HOST_INDEX: LineIndex = LineIndex::of(2);
/// A session lifetime shorter than that of the test group, in seconds.
const SHORT_LIFETIME: u32 = 60;
/// How often a test tells a core the same time.
const REPEATED_CALLS: usize = 3;
/// A byte of the random input of the signatures the tests make.
const RANDOMNESS_BYTE: u8 = 0x17;

/// The test group with `public` at `index` and bytes of the right length for the other keys.
fn group_with(public: &[u8], index: LineIndex) -> TestGroup {
    let suite = first_suite();
    let members: Vec<Vec<u8>> = (0..MEMBERS)
        .map(|position| {
            if position == usize::from(index) {
                public.to_vec()
            } else {
                vec![u8::try_from(position).unwrap().wrapping_add(1); suite.lengths().device_key]
            }
        })
        .collect();
    TestGroup::new(suite, &members, HOST_INDEX)
}

/// `RefHash("CPB key reference", public)`.
fn key_reference(suite: CipherSuite, public: &[u8]) -> Vec<u8> {
    let mut out = vec![0; suite.lengths().hash];
    let input = RefHashInput { label: label::KEY_REFERENCE, value: RefHashValue::Bytes(public) };
    ref_hash(suite_crypto(suite).unwrap(), &input, &mut out).unwrap();
    out
}

/// Checks that `announcement` is the session announcement of the device of `public` in `group`,
/// with `boot_count`, signed with its device key over the Group of the epoch.
fn assert_announces(announcement: &SessionAnnouncement<'_>, group: &TestGroup, public: &[u8], boot_count: Number) {
    let suite = group.suite;
    assert_eq!(announcement.epoch, TEST_EPOCH);
    assert_eq!(announcement.device, key_reference(suite, public).as_slice());
    assert_eq!(announcement.boot_count, boot_count);
    let mut to_be_signed = Bytes::default();
    announcement.write_to_be_signed(suite, &mut to_be_signed).unwrap();
    let crypto = suite_crypto(suite).unwrap();
    verify_signed(crypto, Signer::Device, public, &group.group(), &to_be_signed.0, announcement.device_signature)
        .unwrap();
}

/// The session announcement inside the `AnnouncementWithLine` of a group member at `index`, after
/// checking its group state and its line.
fn announcement_with_line<'a>(bytes: &'a [u8], group: &TestGroup, index: LineIndex) -> SessionAnnouncement<'a> {
    let AnyMessage::AnnouncementWithLine(message) = AnyMessage::decode(bytes, group.suite).unwrap() else {
        panic!("a group member sends its announcement with its line");
    };
    assert_eq!((message.group_state_epoch, message.group_state_number), (group.epoch, TEST_GROUP_STATE_NUMBER));
    let mut line = Bytes::default();
    message.line.write(group.suite, &mut line).unwrap();
    assert_eq!(line.0, group.proven_line(index));
    let Announcement::Session(announcement) = message.announcement else {
        panic!("the own announcement is not addressed");
    };
    announcement
}

#[test]
fn a_member_announces_its_session_with_its_line_once_the_boot_count_is_stored() {
    let config = test_config();
    let mut memory = Memory::new(&config, SESSION_FILL_BYTE);
    let (mut core, public) = keyed_core(&mut memory, config);
    let group = group_with(&public, MEMBER_INDEX);
    for (kind, bytes) in group.member_records(MEMBER_INDEX) {
        load(&mut core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    core.start_session(START).unwrap();
    assert!(poll_message(&mut core).is_none(), "nothing is announced before the record is confirmed");
    assert_eq!(event_kinds(&mut core), [EVENT_KIND_GROUP_DISPLAY_NAMES]);
    confirm_records(&mut core);
    assert_eq!(event_kinds(&mut core), [EVENT_KIND_SESSION_STARTED]);
    let sent = poll_message(&mut core).unwrap();
    assert_eq!(sent.destination, Destination::AllDevices);
    let announcement = announcement_with_line(&sent.bytes, &group, MEMBER_INDEX);
    assert_announces(&announcement, &group, &public, core.state().boot_count.unwrap());
    assert_eq!(announcement.session_key, &core.areas.session_public[..group.suite.lengths().session_key]);
    assert!(poll_message(&mut core).is_none(), "the announcement is given once");
}

#[test]
fn the_host_announces_its_session_alone() {
    let config = test_config();
    let mut memory = Memory::new(&config, SESSION_FILL_BYTE);
    let (mut core, public) = keyed_core(&mut memory, config);
    let group = group_with(&public, HOST_INDEX);
    join_as_host(&mut core, &group);
    let sent = poll_message(&mut core).unwrap();
    let AnyMessage::SessionAnnouncement(announcement) = AnyMessage::decode(&sent.bytes, group.suite).unwrap() else {
        panic!("the host sends its announcement alone");
    };
    assert_announces(&announcement, &group, &public, core.state().boot_count.unwrap());
}

#[test]
fn a_device_outside_any_group_announces_nothing() {
    let config = test_config();
    let mut memory = Memory::new(&config, SESSION_FILL_BYTE);
    let (mut core, _) = keyed_core(&mut memory, config);
    while core.poll_log().unwrap().is_some() {}
    core.start_session(START).unwrap();
    confirm_records(&mut core);
    assert!(poll_message(&mut core).is_none());
    assert!(event_kinds(&mut core).is_empty());
    let errors = core::iter::from_fn(|| core.poll_log().unwrap()).filter(|record| record.level == LogLevel::Error);
    assert_eq!(errors.count(), 0, "having nothing to announce is no error");
    assert_eq!(core.poll_deadline(), Ok(None));
    assert!(core.poll_signature_request().unwrap().is_none());
}

#[test]
fn a_failed_record_of_the_boot_count_leaves_the_session_unannounced() {
    let config = test_config();
    let mut memory = Memory::new(&config, SESSION_FILL_BYTE);
    let (mut core, public) = keyed_core(&mut memory, config);
    let group = group_with(&public, MEMBER_INDEX);
    for (kind, bytes) in group.member_records(MEMBER_INDEX) {
        load(&mut core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    core.start_session(START).unwrap();
    let polled = poll_record(&mut core).unwrap();
    core.confirm_store(polled.store_id, Status::StorageFailed.value(), 0).unwrap();
    assert!(poll_message(&mut core).is_none());
    assert_eq!(event_kinds(&mut core), [EVENT_KIND_GROUP_DISPLAY_NAMES]);
    assert!(core.areas.session_private.iter().all(|byte| *byte == 0), "no key pair was made");
}

#[test]
fn a_device_in_a_group_begins_no_session_before_the_record_of_its_device_key_is_confirmed() {
    let config = config_with(test_limits(), KeyLocation::External);
    let mut memory = Memory::new(&config, SESSION_FILL_BYTE);
    let mut core = memory.core(config);
    core.add_entropy(&entropy(SESSION_ENTROPY_BYTE)).unwrap();
    let (_, public) = key_pair(suite_crypto(first_suite()).unwrap(), Signer::Device);
    let group = group_with(&public, MEMBER_INDEX);
    core.set_external_device_key(u32::from(first_suite().value()), &public).unwrap();
    take_records_again(&mut core);
    for (kind, bytes) in group.member_records(MEMBER_INDEX) {
        load(&mut core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    assert_eq!(core.start_session(START), Err(Status::WrongState));
    // Once it is confirmed, the session begins, with the group taken the first time.
    store_next(&mut core);
    core.start_session(START).unwrap();
    confirm_records(&mut core);
    let request = core.poll_signature_request().unwrap().unwrap();
    assert_eq!(request.purpose, PURPOSE_SESSION_ANNOUNCEMENT, "the session is to be announced");
}

/// A core whose device key is held outside, at `index` of its group: the core, the group, the
/// private key.
fn with_external_key(memory: &mut Memory, index: LineIndex) -> (super::Core<'_>, TestGroup, Vec<u8>) {
    let config = config_with(test_limits(), KeyLocation::External);
    let (private, public) = key_pair(suite_crypto(first_suite()).unwrap(), Signer::Device);
    let mut core = external_core(memory, config, &public);
    let group = group_with(&public, index);
    join(&mut core, &group, index);
    (core, group, private)
}

/// Signs `content` with the device key `private`.
fn sign(suite: CipherSuite, private: &[u8], content: &[u8]) -> Vec<u8> {
    let crypto = suite_crypto(suite).unwrap();
    let randomness = vec![RANDOMNESS_BYTE; crypto.private_lengths().signature(Signer::Device).randomness];
    let mut signature = vec![0; suite.lengths().device_signature];
    crypto.sign(Signer::Device, private, &[content], &randomness, &mut signature).unwrap();
    signature
}

#[test]
fn an_external_device_key_is_asked_for_the_signature_of_the_announcement() {
    let config = config_with(test_limits(), KeyLocation::External);
    let mut memory = Memory::new(&config, SESSION_FILL_BYTE);
    let (mut core, group, private) = with_external_key(&mut memory, MEMBER_INDEX);
    let suite = group.suite;
    assert!(poll_message(&mut core).is_none(), "the announcement waits for its signature");
    assert_eq!(event_kinds(&mut core), [EVENT_KIND_GROUP_DISPLAY_NAMES]);

    let request = core.poll_signature_request().unwrap().unwrap();
    let (request_id, content) = (request.request_id, request.signed_content.to_vec());
    assert_eq!(request.cipher_suite, suite);
    assert_eq!(request.signing_key, SIGNING_KEY_DEVICE);
    assert_eq!(request.message_kind, MessageKind::SessionAnnouncement);
    assert_eq!(request.purpose, PURPOSE_SESSION_ANNOUNCEMENT);
    let public = request.public_key.to_vec();
    assert_eq!(public, core.device_public_key().unwrap());
    assert!(core.poll_signature_request().unwrap().is_none(), "one request is open at a time");

    let signature = sign(suite, &private, &content);
    assert_eq!(core.supply_signature(request_id, &signature[1..]), Err(Status::InvalidArgument));
    assert_eq!(core.last_error().unwrap().rule, Rule::None, "refused for its length, before it is verified");
    assert_eq!(core.supply_signature(request_id.wrapping_add(1), &signature), Err(Status::InvalidArgument));
    let other = sign(suite, &private, b"other content");
    assert_eq!(core.supply_signature(request_id, &other), Err(Status::InvalidArgument));
    assert_eq!(core.last_error().unwrap().rule, Rule::Signature);
    assert!(poll_message(&mut core).is_none(), "a refused signature changes nothing");
    // Without room for the event of the session, nothing changes and the request stays open.
    fill_events(&mut core);
    assert_eq!(core.supply_signature(request_id, &signature), Err(Status::Capacity));
    assert!(poll_message(&mut core).is_none());
    assert!(!event_kinds(&mut core).contains(&EVENT_KIND_SESSION_STARTED));

    core.supply_signature(request_id, &signature).unwrap();
    assert_eq!(event_kinds(&mut core), [EVENT_KIND_SESSION_STARTED]);
    let sent = poll_message(&mut core).unwrap();
    let announcement = announcement_with_line(&sent.bytes, &group, MEMBER_INDEX);
    assert_eq!(announcement.device_signature, signature.as_slice());
    assert_announces(&announcement, &group, &public, core.state().boot_count.unwrap());
    assert_eq!(core.supply_signature(request_id, &signature), Err(Status::InvalidArgument), "the request is closed");
}

#[test]
fn a_cancelled_signature_leaves_the_session_unannounced_until_the_next_session() {
    let config = config_with(test_limits(), KeyLocation::External);
    let mut memory = Memory::new(&config, SESSION_FILL_BYTE);
    let (mut core, group, private) = with_external_key(&mut memory, MEMBER_INDEX);
    let request_id = core.poll_signature_request().unwrap().unwrap().request_id;
    while core.poll_log().unwrap().is_some() {}
    core.cancel_signature_request(request_id).unwrap();
    let record = core.poll_log().unwrap().unwrap();
    assert_eq!(record.status, Status::SignatureCancelled);
    assert_eq!(core.cancel_signature_request(request_id), Err(Status::InvalidArgument));
    assert!(core.poll_signature_request().unwrap().is_none());
    assert!(poll_message(&mut core).is_none());
    assert_eq!(event_kinds(&mut core), [EVENT_KIND_GROUP_DISPLAY_NAMES]);

    core.start_session(START).unwrap();
    confirm_records(&mut core);
    let request = core.poll_signature_request().unwrap().unwrap();
    let (request_id, content) = (request.request_id, request.signed_content.to_vec());
    core.supply_signature(request_id, &sign(group.suite, &private, &content)).unwrap();
    assert!(poll_message(&mut core).is_some());
}

#[test]
fn a_session_of_the_largest_boot_count_that_reaches_its_lifetime_stops_the_device() {
    let config = test_config();
    let mut memory = Memory::new(&config, SESSION_FILL_BYTE);
    let (mut core, public) = keyed_core(&mut memory, config);
    let group = group_with(&public, MEMBER_INDEX);
    join(&mut core, &group, MEMBER_INDEX);
    while poll_message(&mut core).is_some() {}
    while core.poll_event().unwrap().is_some() {}
    // The session runs under the last boot count.
    core.boot_count = Some(Number::LAST);
    let deadline = core.poll_deadline().unwrap().unwrap();
    assert_eq!(core.handle_timeout(deadline), Err(Status::Stopped), "as a start after the last session");
    assert_eq!(
        core.poll_event().unwrap().map(|(event, _)| event),
        Some(Event::Stopped { reason: StopReason::BootCountExhausted })
    );
    let state = core.state();
    assert_eq!(
        (state.role, state.stop_reason, state.boot_count),
        (Role::Stopped, StopReason::BootCountExhausted, Some(Number::LAST))
    );
    assert!(poll_record(&mut core).is_none(), "no boot count past the last");
    assert!(poll_message(&mut core).is_none(), "no session after it");
    assert!(core.areas.session_private.iter().all(|byte| *byte == 0), "the session private key is erased");
}

#[test]
fn a_session_ends_at_its_lifetime_also_without_room_for_the_record_of_the_next_one() {
    for asked in [false, true] {
        let config = test_config();
        let mut memory = Memory::new(&config, SESSION_FILL_BYTE);
        let (mut core, public) = keyed_core(&mut memory, config);
        let group = group_with(&public, MEMBER_INDEX);
        join(&mut core, &group, MEMBER_INDEX);
        while poll_message(&mut core).is_some() {}
        event_kinds(&mut core);
        let boot_count = core.state().boot_count.unwrap();
        let deadline = core.poll_deadline().unwrap().unwrap();
        fill_records(&mut core);
        if asked {
            assert_eq!(core.start_session(deadline), Err(Status::Capacity), "the session asked for cannot begin");
        } else {
            assert_eq!(core.handle_timeout(deadline), Ok(()));
        }
        assert!(is_without_session(&mut core));
        assert!(event_kinds(&mut core).is_empty());
        // The records wait to be taken, which the deadline says.
        assert_eq!(core.poll_deadline(), Ok(Some(deadline)));
        assert_eq!(core.start_session(deadline), Err(Status::Capacity));
        // The first place free in the table of records takes the record of the new session.
        let written = poll_record(&mut core).unwrap();
        assert_eq!(core.state().boot_count, Some(boot_count));
        core.confirm_store(written.store_id, Status::Ok.value(), 0).unwrap();
        assert_eq!(core.state().boot_count, Some(boot_count.plus(1)));
        while let Some(record) = poll_record(&mut core) {
            core.confirm_store(record.store_id, Status::Ok.value(), 0).unwrap();
        }
        assert_eq!(event_kinds(&mut core), [EVENT_KIND_SESSION_STARTED]);
        assert!(poll_message(&mut core).is_some(), "the new session is announced");
        let lifetime = u64::from(TEST_SESSION_LIFETIME) * MILLISECONDS_PER_SECOND;
        assert_eq!(core.poll_deadline(), Ok(Some(deadline + lifetime)), "asked: {asked}");
    }
}

#[test]
fn a_session_asked_for_before_the_lifetime_without_room_for_its_record_leaves_the_one_that_is_on() {
    let config = test_config();
    let mut memory = Memory::new(&config, SESSION_FILL_BYTE);
    let (mut core, public) = keyed_core(&mut memory, config);
    let group = group_with(&public, MEMBER_INDEX);
    join(&mut core, &group, MEMBER_INDEX);
    let deadline = core.poll_deadline().unwrap();
    while poll_message(&mut core).is_some() {}
    fill_records(&mut core);
    let state = core.state();
    assert_eq!(core.start_session(START), Err(Status::Capacity));
    assert_eq!(core.state(), state);
    assert!(core.session.is_some() && deadline.is_some());
}

#[test]
fn the_last_session_ends_at_its_lifetime_and_the_stop_after_it_is_told_of_once_there_is_room() {
    let config = test_config();
    let mut memory = Memory::new(&config, SESSION_FILL_BYTE);
    let (mut core, public) = keyed_core(&mut memory, config);
    let group = group_with(&public, MEMBER_INDEX);
    join(&mut core, &group, MEMBER_INDEX);
    while poll_message(&mut core).is_some() {}
    event_kinds(&mut core);
    core.boot_count = Some(Number::LAST);
    let deadline = core.poll_deadline().unwrap().unwrap();
    fill_events(&mut core);
    assert_eq!(core.handle_timeout(deadline), Err(Status::Stopped));
    assert!(is_without_session(&mut core));
    assert_eq!(core.state().stop_reason, StopReason::BootCountExhausted);
    assert_eq!(event_kinds(&mut core).last(), Some(&EVENT_KIND_STOPPED));
    assert_eq!(core.handle_timeout(deadline), Err(Status::Stopped));
}

#[test]
fn the_session_ends_at_its_lifetime_and_a_new_one_is_announced() {
    let config = test_config();
    let mut memory = Memory::new(&config, SESSION_FILL_BYTE);
    let (mut core, public) = keyed_core(&mut memory, config);
    let group = group_with(&public, MEMBER_INDEX);
    join(&mut core, &group, MEMBER_INDEX);
    let first = poll_message(&mut core).unwrap();
    let first_boot_count = core.state().boot_count;
    let full = u64::from(TEST_SESSION_LIFETIME) * MILLISECONDS_PER_SECOND;
    assert_eq!(core.poll_deadline(), Ok(Some(START)), "events wait to be polled");
    assert_eq!(event_kinds(&mut core), [EVENT_KIND_GROUP_DISPLAY_NAMES, EVENT_KIND_SESSION_STARTED]);
    assert_eq!(core.poll_deadline(), Ok(Some(START + full)));

    assert_eq!(core.set_session_lifetime(0), Err(Status::InvalidArgument));
    core.set_session_lifetime(SHORT_LIFETIME).unwrap();
    let short = u64::from(SHORT_LIFETIME) * MILLISECONDS_PER_SECOND;
    assert_eq!(core.poll_deadline(), Ok(Some(START + short)));
    core.set_session_lifetime(u32::MAX).unwrap();
    assert_eq!(core.poll_deadline(), Ok(Some(START + full)), "the lower of the two holds");
    // A lifetime set while the session runs counts from the start of the session.
    core.handle_timeout(START + MILLISECONDS_PER_SECOND).unwrap();
    core.set_session_lifetime(SHORT_LIFETIME).unwrap();
    assert_eq!(core.poll_deadline(), Ok(Some(START + short)));

    core.handle_timeout(START + short - 1).unwrap();
    assert!(poll_record(&mut core).is_none(), "the session goes on before its deadline");
    core.handle_timeout(START + short).unwrap();
    assert!(core.areas.session_private.iter().all(|byte| *byte == 0), "the session private key is erased");
    assert!(poll_message(&mut core).is_none(), "the new session waits for its record");
    confirm_records(&mut core);
    assert_eq!(core.state().boot_count, first_boot_count.map(|number| number.plus(1)));
    assert_eq!(event_kinds(&mut core), [EVENT_KIND_SESSION_STARTED]);
    let second = poll_message(&mut core).unwrap();
    let old = announcement_with_line(&first.bytes, &group, MEMBER_INDEX);
    let new = announcement_with_line(&second.bytes, &group, MEMBER_INDEX);
    assert_announces(&new, &group, &public, first_boot_count.unwrap().plus(1));
    assert_ne!(old.session_key, new.session_key, "a new session has a new key pair");
    assert_eq!(core.poll_deadline(), Ok(Some(START + short + short)));
}

#[test]
fn a_session_ends_once_at_the_last_time_there_is_and_the_next_one_goes_on() {
    // A session that began long before, and one whose lifetime goes past the last time.
    for began in [START, u64::MAX - 1] {
        let config = test_config();
        let mut memory = Memory::new(&config, SESSION_FILL_BYTE);
        let (mut core, public) = keyed_core(&mut memory, config);
        join(&mut core, &group_with(&public, MEMBER_INDEX), MEMBER_INDEX);
        core.start_session(began).unwrap();
        let settle = |core: &mut super::Core<'_>| {
            confirm_records(core);
            while poll_message(core).is_some() {}
            event_kinds(core);
        };
        settle(&mut core);
        let boot_count = core.state().boot_count.unwrap();
        let lifetime = u64::from(TEST_SESSION_LIFETIME) * MILLISECONDS_PER_SECOND;
        assert_eq!(core.poll_deadline(), Ok(Some(began.saturating_add(lifetime))));
        core.handle_timeout(u64::MAX).unwrap();
        settle(&mut core);
        let next = Some(boot_count.plus(1));
        assert_eq!(core.state().boot_count, next, "the session ends, began at {began}");
        // No time comes after this one: the new session is on in every later call, and no deadline is given.
        for _ in 0..REPEATED_CALLS {
            assert_eq!(core.poll_deadline(), Ok(None));
            core.handle_timeout(u64::MAX).unwrap();
            assert!(poll_record(&mut core).is_none(), "no other session begins, began at {began}");
            assert!(core.session.is_some() && core.state().boot_count == next);
        }
        // The application may begin one.
        core.start_session(u64::MAX).unwrap();
        settle(&mut core);
        assert_eq!(core.state().boot_count, Some(boot_count.plus(2)));
        assert_eq!(core.poll_deadline(), Ok(None));
    }
}

#[test]
fn a_wiped_core_gives_no_message_signature_or_deadline() {
    let config = test_config();
    let mut memory = Memory::new(&config, SESSION_FILL_BYTE);
    let (mut core, public) = keyed_core(&mut memory, config);
    join(&mut core, &group_with(&public, MEMBER_INDEX), MEMBER_INDEX);
    core.wipe().unwrap();
    assert_eq!(core.poll_transmit().err(), Some(Status::WrongState));
    assert_eq!(core.poll_signature_request().err(), Some(Status::WrongState));
    assert_eq!(core.poll_deadline(), Err(Status::WrongState));
    assert_eq!(core.handle_timeout(START), Err(Status::WrongState));
    assert_eq!(core.set_session_lifetime(SHORT_LIFETIME), Err(Status::WrongState));
    assert_eq!(core.supply_signature(1, &[]), Err(Status::WrongState));
    assert_eq!(core.cancel_signature_request(1), Err(Status::WrongState));
}

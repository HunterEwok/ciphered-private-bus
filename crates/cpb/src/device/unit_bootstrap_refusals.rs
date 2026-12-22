// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a host and a new device discard in bootstrapping, and why (format 8.1 to 8.5, 9.9; C.3, rows of
//! the new device and of the host).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::bootstrap_codes::CodeCloseReason;
use super::copied::REFERENCE_FORM;
use super::events::Event;
use super::names::{RecordKind, Role, Rule};
use super::unit_bootstrap_support::*;
use super::unit_group_support::TestGroup;
use super::unit_pipes_support::{Node, collect, memories};
use super::unit_session_support::{SESSION_LOAD_PART, START, join_as_host};
use super::unit_support::{first_suite, load_at};
use crate::codec::{MAX_DISPLAY_NAME_LENGTH, MessageKind};
use crate::status::Status;

/// A host and one new device.
const PAIR: usize = 2;
/// A host and two new devices.
const THREE: usize = 3;
/// Milliseconds of a second.
const MILLISECONDS: u64 = 1000;
/// The bit flipped to make another value of a field.
const FLIPPED_BIT: u8 = 1;
/// The slot of the first copied key.
const FIRST_COPIED: u32 = 0;

/// The time at which the codes opened at [`START`] close.
fn end_of_codes() -> u64 {
    u64::from(VALID_SECONDS).checked_mul(MILLISECONDS).and_then(|time| time.checked_add(START)).unwrap()
}

/// `bytes` with the last one changed: the end of a signature.
fn broken(bytes: &[u8]) -> Vec<u8> {
    let mut changed = bytes.to_vec();
    *changed.last_mut().unwrap() ^= FLIPPED_BIT;
    changed
}

#[test]
fn the_host_answers_no_announcement_for_a_code_that_is_not_open() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, code_id) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let message = message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
    nodes[HOST].core.revoke_bootstrapping_code(START, code_id).unwrap();
    assert_eq!(deliver_all(&mut nodes, &[message]), [(HOST, Rule::BootstrappingCode)]);
    assert!(collect(&mut nodes[..=HOST]).is_empty());
    assert_eq!(closed_codes(&mut nodes[HOST]), [(code_id, CodeCloseReason::Revoked)]);
    // Closed once: it is no code any more.
    assert_eq!(nodes[HOST].core.revoke_bootstrapping_code(START, code_id), Err(Status::InvalidArgument));
}

#[test]
fn a_code_closes_when_its_time_passes_also_without_a_timeout() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, code_id) = issue(&mut nodes[HOST], None);
    assert_eq!(nodes[HOST].core.poll_deadline().unwrap(), Some(end_of_codes()));
    start(&mut nodes[NEW], &code);
    let message = message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
    let length = u64::try_from(message.bytes.len()).unwrap();
    let from = nodes[NEW].address;
    let received = nodes[HOST].core.receive(end_of_codes(), &from, length, 0, &message.bytes);
    assert_eq!(received, Err(Status::Discarded));
    assert_eq!(closed_codes(&mut nodes[HOST]), [(code_id, CodeCloseReason::TimePassed)]);
}

#[test]
fn a_timeout_closes_the_code_and_the_bootstrapping_begun_with_it() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, code_id) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let answer = message_of_bootstrapping(&mut nodes, NEW, MessageKind::BootstrapDeviceAnnouncement);
    nodes[HOST].core.handle_timeout(end_of_codes() - 1).unwrap();
    assert_eq!(closed_codes(&mut nodes[HOST]), []);
    nodes[HOST].core.handle_timeout(end_of_codes()).unwrap();
    assert!(nodes[HOST].core.exchange(0).is_none());
    let new = nodes[NEW].device();
    nodes[HOST].take_events();
    assert!(matches!(nodes[HOST].events[..], [Event::BootstrappingCodeClosed {
        device, code_id: closed, reason: CodeCloseReason::TimePassed, ..
    }] if device == new && closed == code_id));
    assert_eq!(deliver_all(&mut nodes, &[answer]), [(HOST, Rule::BootstrappingCode)]);
}

#[test]
fn a_code_that_names_a_device_is_for_that_device_alone() {
    let mut memories = memories(&bootstrap_config(), THREE);
    let (mut nodes, _) = host_and_new(&mut memories);
    let named = nodes[NEW].device();
    let (code, _) = issue(&mut nodes[HOST], Some(&named));
    let refused = nodes[OTHER].core.start_bootstrapping(START, &code, PROPOSED_NAME);
    assert_eq!(refused, Err(Status::InvalidArgument));
    assert_eq!(nodes[OTHER].core.last_error().unwrap().rule, Rule::BootstrappingCode);
    start(&mut nodes[NEW], &code);
    assert_eq!(settle_all(&mut nodes).1, []);
    assert!(nodes[NEW].events.iter().any(|event| matches!(event, Event::Bootstrapped { .. })));
}

#[test]
fn a_changed_message_of_the_exchange_is_discarded_and_the_exchange_goes_on() {
    let steps = [
        (NEW, HOST, MessageKind::NewDeviceAnnouncement, Rule::Signature),
        (HOST, NEW, MessageKind::BootstrapHostAnnouncement, Rule::Signature),
        (NEW, HOST, MessageKind::BootstrapDeviceAnnouncement, Rule::Signature),
        (HOST, NEW, MessageKind::Packet, Rule::PacketKey),
    ];
    for (from, to, kind, rule) in steps {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new(&mut memories);
        let (code, _) = issue(&mut nodes[HOST], None);
        start(&mut nodes[NEW], &code);
        let message = message_of_bootstrapping(&mut nodes, from, kind);
        assert_eq!(deliver(&mut nodes, to, from, &broken(&message.bytes)), Err(rule), "{kind:?}");
        assert_eq!(deliver(&mut nodes, to, from, &message.bytes), Ok(()), "{kind:?}");
        assert_eq!(settle_all(&mut nodes).1, []);
        assert!(nodes[HOST].core.admission_request(0).is_ok());
    }
}

#[test]
fn a_message_of_the_exchange_counts_once() {
    let steps = [
        (HOST, NEW, MessageKind::BootstrapHostAnnouncement),
        (NEW, HOST, MessageKind::BootstrapDeviceAnnouncement),
        (HOST, NEW, MessageKind::Packet),
    ];
    for (from, to, kind) in steps {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new(&mut memories);
        let (code, _) = issue(&mut nodes[HOST], None);
        start(&mut nodes[NEW], &code);
        let message = message_of_bootstrapping(&mut nodes, from, kind);
        assert_eq!(deliver(&mut nodes, to, from, &message.bytes), Ok(()));
        assert_eq!(deliver(&mut nodes, to, from, &message.bytes), Err(Rule::Once), "{kind:?}");
    }
}

#[test]
fn a_code_bootstraps_one_device() {
    let mut memories = memories(&bootstrap_config(), THREE);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    start(&mut nodes[OTHER], &code);
    let messages = sent(&mut nodes);
    let of = |from| messages.iter().find(|message| message.from == from).unwrap().bytes.clone();
    // Until a device has answered the host, the last one that announced itself is answered.
    let (first, second) = (of(NEW), of(OTHER));
    assert_eq!(deliver(&mut nodes, HOST, NEW, &first), Ok(()));
    assert_eq!(deliver(&mut nodes, HOST, OTHER, &second), Ok(()));
    let answer = message_of_bootstrapping(&mut nodes, OTHER, MessageKind::BootstrapDeviceAnnouncement);
    assert_eq!(deliver(&mut nodes, HOST, OTHER, &answer.bytes), Ok(()));
    // From then on the code is taken.
    assert_eq!(deliver(&mut nodes, HOST, NEW, &first), Err(Rule::BootstrappingCode));
    assert_eq!(settle_all(&mut nodes).1, []);
    assert_eq!(nodes[HOST].core.admission_request(0).unwrap().device, nodes[OTHER].device());
    // The code closed with the first bootstrapping.
    assert_eq!(deliver(&mut nodes, HOST, NEW, &first), Err(Rule::BootstrappingCode));
}

#[test]
fn a_host_with_as_many_admission_requests_as_it_holds_bootstraps_no_further_device() {
    let count = usize::try_from(TEST_REQUESTS).unwrap();
    let mut memories = memories(&bootstrap_config(), count + PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    for new in NEW..=count {
        bootstrap(&mut nodes, new);
    }
    let last = count + 1;
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[last], &code);
    let message = message_of_bootstrapping(&mut nodes, last, MessageKind::NewDeviceAnnouncement);
    assert_eq!(deliver(&mut nodes, HOST, last, &message.bytes), Err(Rule::Capacity));
    // The refusal of one device by the group owner makes the place free.
    let number = nodes[HOST].core.admission_request(0).unwrap().code_number.to_vec();
    nodes[HOST].core.drop_admission_request(&number).unwrap();
    assert_eq!(deliver(&mut nodes, HOST, last, &message.bytes), Err(Rule::Capacity), "its record is not deleted yet");
    store_all(&mut nodes[HOST]);
    assert_eq!(deliver(&mut nodes, HOST, last, &message.bytes), Ok(()));
}

/// The host of a group of its own that keeps the key of `copied` as copied, from its record.
fn join_as_host_with_copied(nodes: &mut [Node<'_>], copied: usize) {
    let device = nodes[copied].device();
    let kind = u16::try_from(RecordKind::CopiedKeyReference.value()).unwrap();
    let record = [
        &kind.to_be_bytes()[..],
        &REFERENCE_FORM.to_be_bytes(),
        &first_suite().value().to_be_bytes(),
        device.as_bytes(),
    ]
    .concat();
    load_at(&mut nodes[HOST].core, RecordKind::CopiedKeyReference, FIRST_COPIED, &record, SESSION_LOAD_PART).unwrap();
    let group = TestGroup::new(first_suite(), &[nodes[HOST].public.clone()], HOST_LINE);
    join_as_host(&mut nodes[HOST].core, &group);
    settle_all(nodes);
}

#[test]
fn a_copied_key_is_not_answered() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut nodes = bootstrap_nodes(&mut memories);
    join_as_host_with_copied(&mut nodes, NEW);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let message = message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &message.bytes), Err(Rule::CopiedKey));
    assert!(sent(&mut nodes).is_empty());
}

#[test]
fn a_device_the_group_state_names_is_no_new_one() {
    // The new device holds the key of a group member and lost the records of the group.
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut nodes = bootstrap_nodes(&mut memories);
    let members = [nodes[HOST].public.clone(), nodes[NEW].public.clone()];
    let group = TestGroup::new(first_suite(), &members, HOST_LINE);
    join_as_host(&mut nodes[HOST].core, &group);
    settle_all(&mut nodes);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let message = message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &message.bytes), Err(Rule::BootstrappingCode));
}

#[test]
fn a_new_device_begins_with_a_code_and_a_name_that_are_whole() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    let longest = vec![b'n'; MAX_DISPLAY_NAME_LENGTH];
    let too_long = [&longest[..], b"n"].concat();
    let new = &mut nodes[NEW].core;
    for (code, name) in [(&code[..], &[][..]), (&code, &too_long), (&code[1..], PROPOSED_NAME), (&[], PROPOSED_NAME)] {
        assert_eq!(new.start_bootstrapping(START, code, name), Err(Status::InvalidArgument));
        assert_eq!(new.state().boot_count, 0, "no session began");
    }
    new.start_bootstrapping(START, &code, &longest).unwrap();
    assert_eq!(settle_all(&mut nodes).1, []);
    assert_eq!(nodes[HOST].core.admission_request(0).unwrap().proposed_display_name, longest);
}

#[test]
fn only_the_side_of_a_function_calls_it() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let own = issue_own(&mut nodes[NEW]);
    let mut out = vec![0; own.len()];
    // A group has the host already: it is no new device.
    let host = &mut nodes[HOST].core;
    assert_eq!(host.issue_device_bootstrapping_code(&mut out), Err(Status::WrongState));
    assert_eq!(host.start_bootstrapping(START, &own, PROPOSED_NAME), Err(Status::WrongState));
    // A code a host issued is not accepted from a new device.
    let (code, code_id) = issue(&mut nodes[HOST], None);
    let host = &mut nodes[HOST].core;
    assert_eq!(host.accept_bootstrapping_code(START, VALID_SECONDS, &code), Err(Status::InvalidArgument));
    assert_eq!(host.last_error().unwrap().rule, Rule::BootstrappingCode);
    // A new device is no host, with its session and once it is bootstrapped.
    start(&mut nodes[NEW], &code);
    for _ in 0..PAIR {
        let new = &mut nodes[NEW].core;
        let mut long = vec![0; code.len()];
        assert_eq!(new.issue_bootstrapping_code(START, VALID_SECONDS, None, &mut long), Err(Status::NotHost));
        assert_eq!(new.accept_bootstrapping_code(START, VALID_SECONDS, &own), Err(Status::NotHost));
        assert_eq!(new.revoke_bootstrapping_code(START, code_id), Err(Status::NotHost));
        assert_eq!(new.admission_request(0), Err(Status::NotHost));
        assert_eq!(new.drop_admission_request(&own), Err(Status::NotHost));
        settle_all(&mut nodes);
    }
    assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
    assert_eq!(nodes[NEW].core.start_bootstrapping(START, &code, PROPOSED_NAME), Err(Status::WrongState));
}

#[test]
fn the_codes_open_at_once_are_limited_and_one_is_open_once() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let own = issue_own(&mut nodes[NEW]);
    let host = &mut nodes[HOST].core;
    let code_id = host.accept_bootstrapping_code(START, VALID_SECONDS, &own).unwrap();
    assert_eq!(host.accept_bootstrapping_code(START, VALID_SECONDS, &own), Err(Status::InvalidArgument));
    assert_eq!(host.accept_bootstrapping_code(START, 0, &own), Err(Status::InvalidArgument), "no time");
    for _ in 1..TEST_CODES {
        issue(&mut nodes[HOST], None);
    }
    let length = nodes[HOST].core.issued_code_length(false).unwrap();
    let mut out = vec![0; length];
    let full = nodes[HOST].core.issue_bootstrapping_code(START, VALID_SECONDS, None, &mut out);
    assert_eq!(full, Err(Status::Capacity));
    assert!(out.iter().all(|byte| *byte == 0));
    nodes[HOST].core.revoke_bootstrapping_code(START, code_id).unwrap();
    let mut short = vec![0; length - 1];
    let refused = nodes[HOST].core.issue_bootstrapping_code(START, VALID_SECONDS, None, &mut short);
    assert_eq!(refused, Err(Status::BufferTooSmall));
    assert!(short.iter().all(|byte| *byte == 0));
    issue(&mut nodes[HOST], None);
}

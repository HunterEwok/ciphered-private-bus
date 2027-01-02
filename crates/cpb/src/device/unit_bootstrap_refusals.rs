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

use super::bootstrap_codes::{CodeCloseReason, CodeNames, CodeSecret, read_code, write_code};
use super::bootstrap_exchange::own_code_length;
use super::copied::REFERENCE_FORM;
use super::events::{EVENT_KIND_ADMISSION_REQUEST_HELD, EVENT_KIND_BOOTSTRAPPING_CODE_CLOSED, Event};
use super::log::KeyReference;
use super::names::{LogLevel, RecordKind, Role, Rule, StopReason, StoreOperation};
use super::receive::rule_of;
use super::unit_bootstrap_support::*;
use super::unit_group_support::{Bytes, TestGroup};
use super::unit_pipes_support::{Node, collect, fill_events, memories};
use super::unit_session_support::{SESSION_LOAD_PART, START, join_as_host};
use super::unit_support::{Memory, built_suites, first_suite, load_at, poll_record};
use crate::codec::{
    AnyMessage, BootstrappingCodeNamedDevice, MAX_DISPLAY_NAME_LENGTH, MAX_TAIL_LENGTH, MessageKind, Number,
    OWN_MINOR_VERSION,
};
use crate::status::Status;

/// A host and one new device.
const PAIR: usize = 2;
/// A host and two new devices.
const THREE: usize = 3;
/// The group state of the host.
const SHOWN: Number = Number::of(2);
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
fn an_answer_of_the_device_after_the_time_of_the_code_is_discarded() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, code_id) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let answer = message_of_bootstrapping(&mut nodes, NEW, MessageKind::BootstrapDeviceAnnouncement);
    let length = u64::try_from(answer.bytes.len()).unwrap();
    let from = nodes[NEW].address;
    let received = nodes[HOST].core.receive(end_of_codes(), &from, length, 0, &answer.bytes);
    assert_eq!(received, Err(Status::Discarded));
    assert_eq!(nodes[HOST].core.last_error().unwrap().rule, Rule::BootstrappingCode);
    assert_eq!(closed_codes(&mut nodes[HOST]), [(code_id, CodeCloseReason::TimePassed)]);
}

#[test]
fn a_code_that_closed_waits_for_a_place_among_the_events() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (_, code_id) = issue(&mut nodes[HOST], None);
    let host = &mut nodes[HOST].core;
    fill_events(host);
    while host.poll_log().unwrap().is_some() {}
    host.revoke_bootstrapping_code(START, code_id).unwrap();
    while let Some(record) = host.poll_log().unwrap() {
        assert_ne!(record.level, LogLevel::Error, "{record:?}");
    }
    assert_eq!(closed_codes(&mut nodes[HOST]), [(code_id, CodeCloseReason::Revoked)]);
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
fn a_second_answer_of_a_host_is_checked_for_its_code_number_first() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let answer = message_of_bootstrapping(&mut nodes, HOST, MessageKind::BootstrapHostAnnouncement).bytes;
    let AnyMessage::BootstrapHostAnnouncement(read) = AnyMessage::decode(&answer, first_suite()).unwrap() else {
        panic!();
    };
    let start = read.code_number.as_ptr().addr() - answer.as_ptr().addr();
    let mut of_another_code = answer.clone();
    of_another_code[start] = !of_another_code[start];
    assert_eq!(deliver(&mut nodes, NEW, HOST, &of_another_code), Err(Rule::BootstrappingCode));
    assert_eq!(deliver(&mut nodes, NEW, HOST, &answer), Ok(()));
    assert_eq!(deliver(&mut nodes, NEW, HOST, &of_another_code), Err(Rule::BootstrappingCode));
    assert_eq!(deliver(&mut nodes, NEW, HOST, &answer), Err(Rule::Once));
}

#[test]
fn the_host_answers_again_only_the_same_message_of_the_same_session() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let announcement = message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &announcement.bytes), Ok(()));
    let answer = sent(&mut nodes);
    let slot = nodes[HOST].core.exchange_slots().find(|slot| nodes[HOST].core.exchange(*slot).is_some()).unwrap();
    // Another session with the boot count of this one.
    let session = nodes[HOST].core.exchange(slot).unwrap().session;
    nodes[HOST].core.exchange_mut(slot).unwrap().session = KeyReference::NONE;
    assert_eq!(deliver(&mut nodes, HOST, NEW, &announcement.bytes), Err(Rule::Session));
    nodes[HOST].core.exchange_mut(slot).unwrap().session = session;
    assert_eq!(deliver_all(&mut nodes, &answer), []);
    let answer = message_of_bootstrapping(&mut nodes, NEW, MessageKind::BootstrapDeviceAnnouncement);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &answer.bytes), Ok(()));
    assert_eq!(collect(&mut nodes[..=HOST]).len(), 1);
    // The bootstrap packet goes again for the same encapsulation alone.
    let encapsulation = nodes[HOST].core.exchange(slot).unwrap().their_encapsulation;
    for (held, packets) in [(KeyReference::NONE, 0), (encapsulation, 1)] {
        nodes[HOST].core.exchange_mut(slot).unwrap().their_encapsulation = held;
        assert_eq!(deliver(&mut nodes, HOST, NEW, &answer.bytes), Err(Rule::Once));
        assert_eq!(collect(&mut nodes[..=HOST]).len(), packets);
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

#[test]
fn a_host_answers_a_new_device_only_with_a_place_left_beside_the_exchanges_that_go_on() {
    let count = usize::try_from(TEST_REQUESTS).unwrap();
    let mut memories = memories(&bootstrap_config(), count + PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    for new in NEW..count {
        bootstrap(&mut nodes, new);
    }
    // One place is left, and two devices come with a code each.
    let [first, second] = [count, count + 1].map(|new| {
        let (code, code_id) = issue(&mut nodes[HOST], None);
        start(&mut nodes[new], &code);
        (message_of_bootstrapping(&mut nodes[..=new], new, MessageKind::NewDeviceAnnouncement), code_id)
    });
    for again in [false, true] {
        assert_eq!(deliver(&mut nodes, HOST, count, &first.0.bytes), Ok(()), "again: {again}");
        store_all(&mut nodes[HOST]);
        collect(&mut nodes);
        assert_eq!(deliver(&mut nodes, HOST, count + 1, &second.0.bytes), Err(Rule::Capacity), "again: {again}");
    }
    // The exchange of the first ends with its code, and the second is answered and bootstrapped.
    nodes[HOST].core.revoke_bootstrapping_code(START, first.1).unwrap();
    assert_eq!(deliver(&mut nodes, HOST, count + 1, &second.0.bytes), Ok(()));
    settle_all(&mut nodes);
    assert_eq!(nodes[count + 1].core.state().role, Role::NewDevice);
    assert_eq!(nodes[HOST].core.admission_request(TEST_REQUESTS - 1).unwrap().device, nodes[count + 1].device());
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
        assert_eq!(new.state().boot_count, None, "no session began");
    }
    new.start_bootstrapping(START, &code, &longest).unwrap();
    assert_eq!(settle_all(&mut nodes).1, []);
    assert_eq!(nodes[HOST].core.admission_request(0).unwrap().proposed_display_name, longest);
}

#[test]
fn the_longest_code_and_name_of_every_suite_have_a_place() {
    let longest = built_suites().into_iter().map(own_code_length).max().unwrap();
    let name = vec![b'n'; MAX_DISPLAY_NAME_LENGTH];
    for suite in built_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        let device = nodes[NEW].device();
        let (code, _) = issue(&mut nodes[HOST], Some(&device));
        assert_eq!(code.len() + MAX_TAIL_LENGTH + name.len(), own_code_length(suite), "{suite:?}");
        assert_eq!(nodes[NEW].core.areas.own_code.len(), longest, "{suite:?}");
        assert_eq!(nodes[NEW].core.start_bootstrapping(START, &code, &name), Ok(()), "{suite:?}");
        assert_eq!(settle_all(&mut nodes).1, [], "{suite:?}");
        assert_eq!(nodes[HOST].core.admission_request(0).unwrap().proposed_display_name, name, "{suite:?}");
    }
}

#[test]
fn a_code_of_a_later_minor_version_with_too_long_a_tail_begins_nothing() {
    let name = vec![b'n'; MAX_DISPLAY_NAME_LENGTH];
    for suite in built_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        let device = nodes[NEW].device();
        let (code, _) = issue(&mut nodes[HOST], Some(&device));
        // The code as a later minor version writes it, with more fields after those of this one than any version
        // has, and one byte less.
        let Ok(AnyMessage::BootstrappingCodeNamedDevice(read)) = AnyMessage::decode(&code, suite) else { panic!() };
        let too_long = [0; MAX_TAIL_LENGTH + 1];
        let later = |tail| {
            let read = BootstrappingCodeNamedDevice { minor_version: OWN_MINOR_VERSION + 1, tail, ..read };
            let mut bytes = Bytes::default();
            AnyMessage::BootstrappingCodeNamedDevice(read).encode(suite, &mut bytes).unwrap();
            bytes.0
        };
        let (refused, taken) = (later(&too_long), later(&too_long[1..]));
        let new = &mut nodes[NEW].core;
        assert_eq!(new.start_bootstrapping(START, &refused, &name), Err(Status::Capacity), "{suite:?}");
        assert_eq!(new.last_error().unwrap().rule, Rule::Capacity, "{suite:?}");
        assert!(new.bootstrapping.is_none() && new.state().boot_count.is_none(), "{suite:?}");
        assert_eq!(new.start_bootstrapping(START, &taken, &name), Ok(()), "{suite:?}");
    }
}

#[test]
fn a_device_whose_records_name_a_group_is_no_new_device_before_its_session() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut again = [HOST, NEW].map(|_| Memory::new(&bootstrap_config(), 0));
    let (nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    let [host_memory, new_memory] = &mut again;
    let mut host = disks[HOST].restart(host_memory, &nodes[HOST]);
    let mut out = vec![0; host.core.device_code_length().unwrap()];
    // Before the group is taken from the records, and after that.
    assert_eq!(host.core.issue_device_bootstrapping_code(&mut out), Err(Status::WrongState));
    start_on(&mut host, &mut disks[HOST]).unwrap();
    assert_eq!(host.core.issue_device_bootstrapping_code(&mut out), Err(Status::WrongState));
    // The records of the other device are of no group: it is a new device once they are taken.
    let mut new = disks[NEW].restart(new_memory, &nodes[NEW]);
    assert_eq!(new.core.issue_device_bootstrapping_code(&mut out), Err(Status::WrongState));
    start_on(&mut new, &mut disks[NEW]).unwrap();
    assert_eq!(new.core.issue_device_bootstrapping_code(&mut out), Ok(out.len()));
}

#[test]
fn a_new_device_takes_no_group_that_names_its_own_confirming_key_as_its_recovery_key() {
    for suite in built_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, group) = host_and_new_of(suite, &mut memories);
        put_in_place(&mut nodes[HOST].core, &group.naming_confirming_key());
        // A code of the host names the Group, with the new device or without it: no session begins with it.
        let new_device = nodes[NEW].device();
        for named in [None, Some(&new_device)] {
            let (code, code_id) = issue(&mut nodes[HOST], named);
            nodes[HOST].core.revoke_bootstrapping_code(START, code_id).unwrap();
            let new = &mut nodes[NEW].core;
            assert_eq!(new.start_bootstrapping(START, &code, PROPOSED_NAME), Err(Status::InvalidArgument));
            assert_eq!(new.last_error().unwrap().rule, Rule::RecoveryKey);
            assert_eq!(new.state().boot_count, None, "no session began");
        }
        // With a code of the new device, the announcement of the host is the first to name the Group.
        let own = issue_own(&mut nodes[NEW]);
        nodes[HOST].core.accept_bootstrapping_code(START, VALID_SECONDS, &own).unwrap();
        start(&mut nodes[NEW], &own);
        let answer = message_of_bootstrapping(&mut nodes, HOST, MessageKind::BootstrapHostAnnouncement);
        assert_eq!(deliver(&mut nodes, NEW, HOST, &answer.bytes), Err(Rule::RecoveryKey));
        assert!(nodes[NEW].core.group_records.next_group.is_none());
    }
}

#[test]
fn a_message_longer_than_the_area_of_a_kind_its_suite_does_not_define_is_of_an_unknown_kind() {
    use crate::codec::{MESSAGE_HEADER_LENGTH, OWN_MAJOR_VERSION};
    let config = bootstrap_config();
    for suite in config.suites() {
        let mut has_undefined = false;
        let mut memories = memories(&config, PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        let (code, _) = issue(&mut nodes[HOST], None);
        start(&mut nodes[NEW], &code);
        message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
        let length = u32::try_from(nodes[HOST].core.areas.message_in.len()).unwrap();
        for kind in (0..=u8::MAX).filter_map(MessageKind::from_value).filter(|kind| *kind != MessageKind::Packet) {
            // Its length field also says one byte less than comes: the kind is checked first.
            let mut message = vec![OWN_MAJOR_VERSION, OWN_MINOR_VERSION, kind.value()];
            message.extend_from_slice(&length.to_be_bytes());
            message.resize(MESSAGE_HEADER_LENGTH + nodes[HOST].core.areas.message_in.len() + 1, 0);
            let read = AnyMessage::decode(&message, suite).map(|_| ()).unwrap_err();
            let rule = if rule_of(&read) == Rule::UnknownKind { Rule::UnknownKind } else { Rule::Length };
            for to in [HOST, NEW] {
                let from = PAIR - 1 - to;
                assert_eq!(deliver(&mut nodes, to, from, &message), Err(rule), "{suite:?} {kind:?} {to}");
            }
            has_undefined |= rule == Rule::UnknownKind;
        }
        // The suites whose short bootstrapping code ends without a confirmation of the device define no such kind.
        assert_eq!(has_undefined, suite.lengths().short_code_device_confirmation.is_none(), "{suite:?}");
    }
}

#[cfg(feature = "suite-0x0005")]
#[test]
fn a_new_device_calls_a_packet_heavier_than_any_of_its_suite_malformed() {
    use super::unit_pipes::most_sealed_bytes;
    use crate::codec::{CipherSuite, OWN_MAJOR_VERSION, OWN_MINOR_VERSION, PACKET_HEADER_LENGTH};
    let suite = CipherSuite::Gost256Gost512KuznyechikMgmStreebog256;
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new_of(suite, &mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
    let most = most_sealed_bytes(suite);
    for (sealed, rule) in [(most, Rule::Capacity), (most + 1, Rule::Malformed)] {
        let mut packet = vec![OWN_MAJOR_VERSION, OWN_MINOR_VERSION, MessageKind::Packet.value()];
        packet.resize(PACKET_HEADER_LENGTH + sealed, 0);
        assert_eq!(deliver(&mut nodes, NEW, HOST, &packet), Err(rule), "{sealed} sealed bytes");
    }
}

#[test]
fn a_stopped_host_refuses_the_functions_of_the_codes_as_stopped() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let own = issue_own(&mut nodes[NEW]);
    let host = &mut nodes[HOST].core;
    let mut out = vec![0; host.issued_code_length(false).unwrap()];
    host.stop(StopReason::OwnKeyCopied).unwrap();
    assert_eq!(host.issue_bootstrapping_code(START, VALID_SECONDS, None, &mut out), Err(Status::Stopped));
    assert_eq!(host.accept_bootstrapping_code(START, VALID_SECONDS, &own), Err(Status::Stopped));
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
fn a_code_of_a_new_device_with_the_code_number_of_an_admission_request_held_is_not_accepted() {
    let mut memories = memories(&bootstrap_config(), THREE);
    let (mut nodes, _) = host_and_new(&mut memories);
    let own = issue_own(&mut nodes[NEW]);
    nodes[HOST].core.accept_bootstrapping_code(START, VALID_SECONDS, &own).unwrap();
    start(&mut nodes[NEW], &own);
    assert_eq!(settle_all(&mut nodes).1, []);
    let number = nodes[HOST].core.admission_request(0).unwrap().code_number.to_vec();
    // The code of another device with the same secret has the same code number.
    let secret = CodeSecret::new(read_code(&own, first_suite()).unwrap().secret).unwrap();
    let other = nodes[OTHER].device();
    let mut of_other = Bytes::default();
    write_code(first_suite(), &secret, &CodeNames::ByDevice { new_device: other.as_bytes() }, &mut of_other).unwrap();
    let host = &mut nodes[HOST].core;
    for code in [&own, &of_other.0] {
        assert_eq!(host.accept_bootstrapping_code(START, VALID_SECONDS, code), Err(Status::InvalidArgument));
        assert_eq!(host.last_error().unwrap().rule, Rule::Once);
    }
    // The group owner refuses the device: the number is free once the record of the request is deleted.
    host.drop_admission_request(&number).unwrap();
    assert_eq!(host.admission_request(0), Err(Status::Empty));
    let deletion = poll_record(host).unwrap();
    assert_eq!((deletion.kind, deletion.operation), (RecordKind::AdmissionRequest, StoreOperation::Delete));
    for status in [Status::StorageFailed, Status::Ok] {
        assert_eq!(
            host.accept_bootstrapping_code(START, VALID_SECONDS, &of_other.0),
            Err(Status::InvalidArgument),
            "{status:?}"
        );
        assert_eq!(host.last_error().unwrap().rule, Rule::Once);
        let deletion = if status == Status::Ok {
            host.handle_timeout(START).unwrap();
            poll_record(host).unwrap()
        } else {
            deletion.clone()
        };
        host.confirm_store(deletion.store_id, status.value(), 0).unwrap();
    }
    assert!(host.accept_bootstrapping_code(START, VALID_SECONDS, &of_other.0).is_ok());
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

#[test]
fn a_code_whose_time_passed_makes_room_in_every_function_of_the_codes() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let own = issue_own(&mut nodes[NEW]);
    let end = end_of_codes();
    let passed =
        |nodes: &mut [Node<'_>]| closed_codes(&mut nodes[HOST]).iter().map(|closed| closed.1).collect::<Vec<_>>();
    let mut code = vec![0; nodes[HOST].core.issued_code_length(false).unwrap()];
    let (_, code_id) = issue(&mut nodes[HOST], None);
    assert_eq!(nodes[HOST].core.revoke_bootstrapping_code(end, code_id), Err(Status::InvalidArgument));
    assert_eq!(passed(&mut nodes), [CodeCloseReason::TimePassed]);
    issue(&mut nodes[HOST], None);
    nodes[HOST].core.accept_bootstrapping_code(end, VALID_SECONDS, &own).unwrap();
    assert_eq!(passed(&mut nodes), [CodeCloseReason::TimePassed]);
    nodes[HOST].core.issue_bootstrapping_code(end, VALID_SECONDS, None, &mut code).unwrap();
    // Both are open at the last moment before their end, and none after it.
    let of_both = end_of_codes() + end - START;
    let refused = nodes[HOST].core.issue_bootstrapping_code(of_both - 1, VALID_SECONDS, None, &mut code);
    assert_eq!(refused, Err(Status::Capacity));
    assert_eq!(passed(&mut nodes), []);
    // The place of a code that closed is free at once, before the application is told of it.
    nodes[HOST].core.issue_bootstrapping_code(of_both, VALID_SECONDS, None, &mut code).unwrap();
    assert!(nodes[HOST].core.accept_bootstrapping_code(of_both, VALID_SECONDS, &own).is_ok());
    assert_eq!(passed(&mut nodes), [CodeCloseReason::TimePassed; 2]);
}

#[test]
fn a_code_closed_while_the_events_are_full_frees_its_place_and_is_told_later() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let host = &mut nodes[HOST];
    let mut code = vec![0; host.core.issued_code_length(false).unwrap()];
    let mut issue_at = |host: &mut Node<'_>, now| {
        host.core.issue_bootstrapping_code(now, VALID_SECONDS, None, &mut code).map(|(_, code_id)| code_id)
    };
    let end = end_of_codes();
    let revoked = issue_at(host, START).unwrap();
    let passed = issue_at(host, START).unwrap();
    assert_eq!(issue_at(host, START), Err(Status::Capacity));
    host.take_events();
    host.events.clear();
    fill_events(&mut host.core);
    // The place of a revoked code, and of one whose time passed, serves the next code at once.
    host.core.revoke_bootstrapping_code(START, revoked).unwrap();
    let second_revoked = issue_at(host, end - 1).unwrap();
    assert_eq!(issue_at(host, end - 1), Err(Status::Capacity));
    let open = issue_at(host, end).unwrap();
    // A code that closes in a place whose code before it is not told yet keeps the place.
    host.core.revoke_bootstrapping_code(end, second_revoked).unwrap();
    assert_eq!(issue_at(host, end), Err(Status::Capacity));
    assert!(!host.core.events.has_room(host.core.event_table));
    // The application takes its events: it is told of every code, and the place is free.
    let mut closed = closed_codes(host);
    closed.sort_by_key(|(code_id, _)| *code_id);
    let expected = [
        (revoked, CodeCloseReason::Revoked),
        (passed, CodeCloseReason::TimePassed),
        (second_revoked, CodeCloseReason::Revoked),
    ];
    assert_eq!(closed, expected);
    issue_at(host, end).unwrap();
    host.core.revoke_bootstrapping_code(end, open).unwrap();
    assert_eq!(closed_codes(host), [(open, CodeCloseReason::Revoked)]);
}

#[test]
fn the_codes_that_closed_are_all_told_at_once_when_the_events_have_room() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let host = &mut nodes[HOST];
    let mut code = vec![0; host.core.issued_code_length(false).unwrap()];
    let mut issue = |host: &mut Node<'_>| {
        host.core.issue_bootstrapping_code(START, VALID_SECONDS, None, &mut code).map(|(_, code_id)| code_id).unwrap()
    };
    let (first, other) = (issue(host), issue(host));
    host.take_events();
    host.events.clear();
    fill_events(&mut host.core);
    // Two codes close in the place of the first, one after the other, and one in the other place.
    host.core.revoke_bootstrapping_code(START, first).unwrap();
    let second = issue(host);
    host.core.revoke_bootstrapping_code(START, second).unwrap();
    host.core.revoke_bootstrapping_code(START, other).unwrap();
    // The events are taken without another step of the core, which then tells of the codes once.
    while host.core.events.pop(host.core.event_table) {}
    host.core.report_closed_codes().unwrap();
    let told = core::iter::from_fn(|| {
        host.core.events.pop(host.core.event_table).then(|| *host.core.taken_event().unwrap().0)
    })
    .map(|event| match event {
        Event::BootstrappingCodeClosed { code_id, .. } => code_id,
        other => panic!("{other:?}"),
    });
    assert_eq!(told.collect::<Vec<_>>(), [first, second, other]);
}

#[test]
fn a_code_is_issued_for_some_time_and_a_whole_key_reference() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let new = nodes[NEW].device();
    let host = &mut nodes[HOST].core;
    let mut code = vec![0; host.issued_code_length(true).unwrap()];
    let short = &new.as_bytes()[1..];
    for (valid_seconds, device) in [(0, None), (0, Some(new.as_bytes())), (VALID_SECONDS, Some(short))] {
        let refused = host.issue_bootstrapping_code(START, valid_seconds, device, &mut code);
        assert_eq!(refused, Err(Status::InvalidArgument));
    }
    // A host that lacks the whole group state shows it to no new device.
    host.hosted = None;
    let refused = host.issue_bootstrapping_code(START, VALID_SECONDS, None, &mut code);
    assert_eq!(refused, Err(Status::Capacity));
}

#[test]
fn a_device_whose_exchange_ends_before_its_request_is_forgotten() {
    // The code is revoked, or the device lost what it had written and begins again.
    for revokes in [true, false] {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let mut again = Memory::new(&bootstrap_config(), 0);
        let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
        let device = nodes[NEW].device();
        let (code, code_id) = issue(&mut nodes[HOST], None);
        start(&mut nodes[NEW], &code);
        store_on(&mut nodes[NEW], &mut disks[NEW]);
        let packet = message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
        assert_eq!(deliver(&mut nodes, NEW, HOST, &packet.bytes), Ok(()));
        let messages = sent(&mut nodes);
        let announced = messages.iter().find(|message| kind_of(&message.bytes) != MessageKind::Packet).unwrap();
        assert_eq!(deliver(&mut nodes, HOST, NEW, &announced.bytes), Ok(()));
        assert!(nodes[HOST].core.peer_slot(device.as_bytes()).is_some());
        if revokes {
            nodes[HOST].core.revoke_bootstrapping_code(START, code_id).unwrap();
        } else {
            nodes[NEW] = disks[NEW].restart(&mut again, &nodes[NEW]);
            start_on(&mut nodes[NEW], &mut disks[NEW]).unwrap();
            start(&mut nodes[NEW], &code);
            let announcement = message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
            assert_eq!(deliver(&mut nodes, HOST, NEW, &announcement.bytes), Ok(()));
        }
        assert!(nodes[HOST].core.peer_slot(device.as_bytes()).is_none(), "revokes: {revokes}");
    }
}

#[test]
fn a_device_whose_key_was_copied_meanwhile_is_answered_no_more() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let answer = message_of_bootstrapping(&mut nodes, NEW, MessageKind::BootstrapDeviceAnnouncement);
    keep_as_copied(&mut nodes, NEW);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &answer.bytes), Err(Rule::CopiedKey));
}

/// Gives the host of `nodes` the table of a host that keeps the key of `copied` as copied.
fn keep_as_copied(nodes: &mut [Node<'_>], copied: usize) {
    let mut others = memories(&bootstrap_config(), PAIR);
    let mut with_copied = bootstrap_nodes(&mut others);
    join_as_host_with_copied(&mut with_copied, copied);
    assert_eq!(with_copied[copied].device(), nodes[copied].device());
    nodes[HOST].core.copied_table.copy_from_slice(with_copied[HOST].core.copied_table);
}

#[test]
fn a_device_whose_key_was_copied_after_the_answer_gets_no_admission_request() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let answer = message_of_bootstrapping(&mut nodes, NEW, MessageKind::BootstrapDeviceAnnouncement);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &answer.bytes), Ok(()));
    let last = message_of_bootstrapping(&mut nodes, NEW, MessageKind::Packet);
    keep_as_copied(&mut nodes, NEW);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &last.bytes), Err(Rule::CopiedKey));
    store_all(&mut nodes[HOST]);
    assert_eq!(nodes[HOST].core.admission_request(0), Err(Status::Empty));
}

#[test]
fn an_acknowledgement_without_room_to_tell_of_its_request_leaves_the_code_open() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let answer = message_of_bootstrapping(&mut nodes, NEW, MessageKind::BootstrapDeviceAnnouncement);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &answer.bytes), Ok(()));
    let last = message_of_bootstrapping(&mut nodes, NEW, MessageKind::Packet);
    nodes[HOST].take_events();
    fill_events(&mut nodes[HOST].core);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &last.bytes), Err(Rule::Capacity));
    assert!(poll_record(&mut nodes[HOST].core).is_none());
    // The events polled, nothing of it is left to tell; the same bytes are taken then.
    let kinds = nodes[HOST].event_kinds();
    let ends = [EVENT_KIND_BOOTSTRAPPING_CODE_CLOSED, EVENT_KIND_ADMISSION_REQUEST_HELD];
    assert!(!ends.iter().any(|end| kinds.contains(end)), "{kinds:?}");
    assert_eq!(nodes[HOST].core.admission_request(0), Err(Status::Empty));
    assert_eq!(deliver(&mut nodes, HOST, NEW, &last.bytes), Ok(()));
    store_all(&mut nodes[HOST]);
    let kinds = nodes[HOST].event_kinds();
    assert!(ends.iter().all(|end| kinds.contains(end)), "{kinds:?}");
}

#[test]
fn a_host_without_a_group_state_of_its_epoch_answers_no_new_device() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    // As after an owner key update, before the first group state of the epoch.
    let state_epoch = nodes[HOST].core.group.unwrap().state_epoch;
    nodes[HOST].core.group.as_mut().unwrap().state_epoch = state_epoch.wrapping_sub(1);
    start(&mut nodes[NEW], &code);
    let announcement = message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &announcement.bytes), Err(Rule::Epoch));
    assert_eq!(closed_codes(&mut nodes[HOST]), []);
    // The code is open still, and the announcement repeated is answered.
    nodes[HOST].core.group.as_mut().unwrap().state_epoch = state_epoch;
    let again = repeated(&mut nodes);
    assert_eq!(deliver_all(&mut nodes, &again), []);
    assert_eq!(settle_all(&mut nodes).1, []);
    assert!(nodes[HOST].core.admission_request(0).is_ok());
}

#[test]
fn a_code_that_names_the_group_of_another_epoch_is_not_answered() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, group) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    let suite = first_suite();
    // The code as a host of the epoch after wrote it, with the same secret.
    let read = read_code(&code, suite).unwrap();
    let next = group.naming_recovery_key().in_next_epoch(Number::FIRST);
    let host = nodes[HOST].device();
    let names = CodeNames::ByHost { group: next.group(), host: host.as_bytes(), new_device: None };
    let mut other = Bytes::default();
    write_code(suite, &CodeSecret::new(read.secret).unwrap(), &names, &mut other).unwrap();
    start(&mut nodes[NEW], &other.0);
    let announcement = message_of_bootstrapping(&mut nodes, NEW, MessageKind::NewDeviceAnnouncement);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &announcement.bytes), Err(Rule::Signature));
    // The code is not used up.
    start(&mut nodes[NEW], &code);
    assert_eq!(settle_all(&mut nodes).1, []);
    assert!(nodes[HOST].core.admission_request(0).is_ok());
}

/// A threshold of transfer numbers above every transfer of the tests.
const FORGOTTEN_TRANSFERS: u32 = 5;

#[test]
fn a_device_that_is_bootstrapped_raises_no_threshold_of_transfer_numbers() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _) = host_and_new(&mut memories);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    settle_all(&mut nodes);
    assert!(nodes[NEW].core.is_bootstrapped());
    // It takes no transfer, so it has none to forget: the function changes nothing.
    let host = nodes[HOST].device();
    let new = &mut nodes[NEW].core;
    let slot = new.peer_slot(host.as_bytes()).unwrap();
    assert_eq!(new.forget_transfers(host.as_bytes(), FORGOTTEN_TRANSFERS), Ok(()));
    assert_eq!(new.peer_table[slot].peer.as_ref().unwrap().pipe.transfer_threshold, 0);
    let unknown = Err(Status::UnknownTransfer);
    assert_eq!(new.forget_packets(host.as_bytes(), FORGOTTEN_TRANSFERS, FORGOTTEN_TRANSFERS), unknown);
}

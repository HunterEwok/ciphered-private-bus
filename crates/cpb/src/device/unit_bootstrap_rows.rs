// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The rows of C.3 for a new device, a device bootstrapped and the host that bootstrapped it, over every
//! kind of message and packet of the vectors: what each discards, and what the end of a session, the limit
//! of failed packets and the group closure do to a bootstrapping (format 6.6, 7.1, 8.5, 9.4, 9.9, 9.10).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use serde_json::Value;

use super::Core;
use super::bootstrap_codes::CodeCloseReason;
use super::events::{EVENT_KIND_GROUP_STATE_ACCEPTED, Event};
use super::group::TAIL_ALLOWANCE;
use super::names::{RecordKind, Role, Rule, StopReason};
use super::packets::seal_into;
use super::unit_bootstrap_support::*;
use super::unit_copied::evidence_of;
use super::unit_group_support::TestGroup;
use super::unit_packets_support::{LATER_MINOR_VERSION, device_private, sealed_by};
use super::unit_pipes_support::{Node, assert_sent_back, memories, session_in, signed_with};
use super::unit_session_support::{START, poll_message};
use super::unit_support::{Memory, first_suite};
use crate::codec::{
    AnyMessage, BootstrapPacketContent, Element, LinePacketContent, MESSAGE_HEADER_LENGTH, MessageKind, NamedLine,
    PACKET_HEADER_LENGTH, PacketContent, PacketKind, ProvenLine, Reader,
};
use crate::crypto::suite_crypto;
use crate::limits::FailedOpenCounter;
use crate::status::Status;

/// A host and one new device.
const PAIR: usize = 2;
/// The group state of the host when it bootstraps the device, and the one that names it.
const SHOWN: u32 = 2;
const NAMING: u32 = 3;
/// The application protocol and the length of a transfer.
const PROTOCOL: u16 = 9;
const TRANSFER_LENGTH: u32 = 1;
/// A transfer that a device did not open, and its first packet.
const NO_TRANSFER: u32 = 1;
const FIRST_PACKET: u32 = 1;
/// A byte of the key reference of a device the core does not know.
const UNKNOWN_BYTE: u8 = 0xEE;
/// A bit changed in the tag of a packet.
const FLIPPED_BIT: u8 = 1;
/// A session lifetime of the application, in seconds and milliseconds.
const LIFETIME: u32 = 60;
const LIFETIME_MILLISECONDS: u64 = 60_000;
/// The directory of the vectors of messages, a file for each cipher suite.
const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/vectors-c4ce412/format");
/// Hexadecimal digits of a byte, and the base.
const DIGITS: usize = 2;
const RADIX: u32 = 16;
/// The bytes of `length` in the header of a message, and those of `cipher_suite` in a group
/// closure, its first field (format 3.1, 6.6).
const LENGTH_FIELD: core::ops::Range<usize> = 3..MESSAGE_HEADER_LENGTH;
const SUITE_OF_A_GROUP_CLOSURE: core::ops::Range<usize> = MESSAGE_HEADER_LENGTH..MESSAGE_HEADER_LENGTH + 2;
/// A value of `cipher_suite` that no suite has, and a byte added after the last field of a message.
const UNREGISTERED_SUITE: u16 = 0x0007;
const BYTE_PAST_THE_LAST_FIELD: u8 = 0xA5;
/// The kinds of packets of a pair exchange and of an exchange of bootstrapping.
const PACKET_KINDS: usize = 10;

/// The well-formed vectors read as `read_as` in the suite of the tests: the type and the bytes.
fn well_formed(read_as: &str) -> Vec<(String, Vec<u8>)> {
    let path = format!("{VECTORS}/{:#06x}.json", first_suite().value());
    let file: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let vectors = file["vectors"].as_array().unwrap();
    vectors
        .iter()
        .filter(|vector| vector["read_as"] == read_as && vector["id"].as_str().unwrap().ends_with("/well-formed"))
        .map(|vector| {
            let text = vector["bytes"].as_str().unwrap();
            let bytes = (0..text.len()).step_by(DIGITS).map(|at| {
                let end = at.checked_add(DIGITS).unwrap();
                u8::from_str_radix(&text[at..end], RADIX).unwrap()
            });
            (vector["type"].as_str().unwrap().to_owned(), bytes.collect())
        })
        .collect()
}

/// Gives every well-formed message of the vectors to node `to`, which discards each and does nothing:
/// those whose type is in `checked` by a check of their own, every other as of no kind it takes.
fn assert_discards_every_message(nodes: &mut [Node<'_>], to: usize, checked: &[&str]) {
    let before = nodes[to].core.state();
    let messages = well_formed("message");
    assert!(checked.iter().all(|name| messages.iter().any(|(given, _)| given == name)));
    for (name, bytes) in messages {
        let discarded = deliver(nodes, to, HOST, &bytes);
        if checked.contains(&name.as_str()) {
            assert!(!matches!(discarded, Ok(()) | Err(Rule::None)), "{name}: {discarded:?}");
        } else {
            assert_eq!(discarded, Err(Rule::None), "{name}");
        }
    }
    assert!(store_all(&mut nodes[to]).is_empty());
    assert!(poll_message(&mut nodes[to].core).is_none());
    let after = nodes[to].core.state();
    assert_eq!(
        (after.role, after.epoch, after.boot_count, after.group_state_number),
        (before.role, before.epoch, before.boot_count, before.group_state_number)
    );
}

#[test]
fn a_new_device_takes_nothing_but_the_messages_of_its_bootstrapping() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    start_on(&mut nodes[NEW], &mut disks[NEW]).unwrap();
    // Not every suite has a short code, and the vectors of one without it no message of it.
    let of_short_code = ["ShortCodeHostAnnouncement", "ShortCodeConfirmation"];
    let has_short_code = first_suite().lengths().short_code_digits.is_some();
    let mut checked = vec!["BootstrapHostAnnouncement", "Packet"];
    checked.extend(of_short_code.into_iter().filter(|_| has_short_code));
    // In a session without a code it takes none, also of bootstrapping.
    assert_discards_every_message(&mut nodes, NEW, &checked);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    store_on(&mut nodes[NEW], &mut disks[NEW]);
    assert!(poll_message(&mut nodes[NEW].core).is_some());
    assert_discards_every_message(&mut nodes, NEW, &checked);
}

#[test]
fn a_new_device_that_bootstraps_with_no_code_names_the_rule_of_reading_a_message_breaks() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    start_on(&mut nodes[NEW], &mut disks[NEW]).unwrap();
    let messages = well_formed("message");
    let of = |name: &str| messages.iter().find(|(given, _)| given == name).unwrap().1.clone();
    // A message of a kind that names no cipher suite, with a byte past its last field that its
    // length counts: no cipher suite of the device reads it.
    let whole = of("BootstrappingCodeFromDevice");
    let mut longer = whole.clone();
    longer.push(BYTE_PAST_THE_LAST_FIELD);
    let length = u32::try_from(longer.len() - MESSAGE_HEADER_LENGTH).unwrap();
    longer[LENGTH_FIELD].copy_from_slice(&length.to_be_bytes());
    assert_eq!(deliver(&mut nodes, NEW, HOST, &longer), Err(Rule::Malformed));
    // A message that names a cipher suite the device does not have.
    let mut of_another_suite = of("GroupClosure");
    of_another_suite[SUITE_OF_A_GROUP_CLOSURE].copy_from_slice(&UNREGISTERED_SUITE.to_be_bytes());
    assert_eq!(deliver(&mut nodes, NEW, HOST, &of_another_suite), Err(Rule::CipherSuite));
    // The same messages as the vectors have them break no rule of reading: the device takes
    // neither.
    assert_eq!(deliver(&mut nodes, NEW, HOST, &whole), Err(Rule::None));
    assert_eq!(deliver(&mut nodes, NEW, HOST, &of("GroupClosure")), Err(Rule::None));
}

#[test]
fn a_bootstrapped_device_discards_every_message_but_those_of_its_group_and_its_host() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    let checked =
        ["GroupClosure", "OwnerKeyUpdate", "SessionAnnouncement", "AddressedSessionAnnouncement", "HostLine", "Packet"];
    assert_discards_every_message(&mut nodes, NEW, &checked);
}

/// Seals each packet content of the vectors by node `from` for node `to`, which discards all but those of
/// `taken` as packets it does not take.
fn assert_discards_every_packet(nodes: &mut [Node<'_>], from: usize, to: usize, checked: &[&str]) {
    let contents = well_formed("packet_content");
    assert_eq!(contents.len(), PACKET_KINDS);
    let receiver = nodes[to].device();
    for (name, bytes) in contents.iter().filter(|(name, _)| !checked.contains(&name.as_str())) {
        let content = PacketContent::decode(bytes, first_suite()).unwrap();
        let packet = sealed_by(&mut nodes[from].core, &receiver, &content);
        let rule = deliver(nodes, to, from, &packet).unwrap_err();
        // A kind that goes the other way is refused for its key.
        assert!([Rule::None, Rule::PacketKindForKey].contains(&rule), "{name}: {rule:?}");
    }
}

#[test]
fn a_bootstrapped_device_and_its_host_take_no_packet_of_group_members_from_each_other() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, group) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    let updating = ["GroupStateUpdatePacketContent", "LinePacketContent"];
    assert_discards_every_packet(&mut nodes, HOST, NEW, &updating);
    assert_discards_every_packet(&mut nodes, NEW, HOST, &[]);
    assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
    // The line of the host, which names it, the device takes.
    let bytes = [group.proven_line(HOST_LINE), group.salted_name(HOST_LINE)].concat();
    let named_line = NamedLine::read(&mut Reader::new(&bytes), first_suite()).unwrap();
    let content = PacketContent::Line(LinePacketContent { group_state_number: SHOWN, named_line });
    let new = nodes[NEW].device();
    let packet = sealed_by(&mut nodes[HOST].core, &new, &content);
    assert_eq!(deliver(&mut nodes, NEW, HOST, &packet), Ok(()));
}

/// Every content of the vectors sealed by node `from` under its key of the one exchange it holds.
fn sealed_in_exchange(core: &mut Core<'_>, content: &PacketContent<'_>) -> Vec<u8> {
    let suite = first_suite();
    let slot = core.exchange_slots().find(|slot| core.exchange(*slot).is_some_and(|held| held.keys.is_some())).unwrap();
    let keys = core.exchange_mut(slot).unwrap().keys.as_mut().unwrap();
    let mut encoded = super::unit_group_support::Bytes::default();
    content.encode(suite, &mut encoded).unwrap();
    let mut out = [&[0; PACKET_HEADER_LENGTH][..], &encoded.0, &vec![0; suite.lengths().aead_tag]].concat();
    let length = seal_into(suite_crypto(suite).unwrap(), suite, keys, content, &mut out).unwrap().unwrap();
    out.truncate(length);
    out
}

/// More log records than a device queues for one message.
const MOST_LOG_RECORDS: usize = 64;
/// The fields of a later minor version at the end of a message: one byte more than the core holds
/// (`group::TAIL_ALLOWANCE`).
const ONE_BYTE_TAIL: &[u8] = &[0];

/// The group state of `group` signed again with a field of a later minor version: in the group state itself
/// or, if `in_confirmation`, in its owner key confirmation.
fn group_state_with_a_tail(group: &TestGroup, in_confirmation: bool) -> TestGroup {
    let mut longer = group.clone();
    if in_confirmation {
        longer.confirmation_tail = ONE_BYTE_TAIL.to_vec();
        longer.sign();
    } else {
        longer.sign_with_tail(LATER_MINOR_VERSION, ONE_BYTE_TAIL);
    }
    longer
}

#[test]
fn a_group_state_shown_that_is_longer_than_the_device_holds_is_discarded_and_nothing_of_it_written() {
    assert_eq!(TAIL_ALLOWANCE, 0, "a tail of one byte is more than the core holds");
    for in_confirmation in [false, true] {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, mut disks, group) = pair_on_disks(&mut memories, SHOWN);
        let longer = group_state_with_a_tail(&group, in_confirmation);
        let (code, _) = issue(&mut nodes[HOST], None);
        start(&mut nodes[NEW], &code);
        let shown = message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
        let Ok(AnyMessage::GroupState(group_state)) = AnyMessage::decode(&longer.state, first_suite()) else {
            panic!("the group state with a tail is well formed")
        };
        let line = longer.proven_line(HOST_LINE);
        let line = ProvenLine::read(&mut Reader::new(&line), first_suite()).unwrap();
        let content = PacketContent::Bootstrap(BootstrapPacketContent {
            group_state,
            host_line: line.line,
            host_line_proof: line.proof,
        });
        let packet = sealed_in_exchange(&mut nodes[HOST].core, &content);
        // The device holds no group state that long: it writes no record of it, and reports no error of
        // its own.
        assert_eq!(deliver(&mut nodes, NEW, HOST, &packet), Err(Rule::Capacity));
        assert_eq!(store_on(&mut nodes[NEW], &mut disks[NEW]), []);
        let logged: Vec<_> =
            core::iter::from_fn(|| nodes[NEW].core.poll_log().unwrap()).take(MOST_LOG_RECORDS).collect();
        assert!(logged.len() < MOST_LOG_RECORDS, "log records without end");
        assert!(logged.iter().all(|record| record.status != Status::Internal), "{logged:?}");
        // It starts from what it wrote, outside any group.
        let mut memory = Memory::new(&bootstrap_config(), 0);
        let mut restarted = disks[NEW].restart(&mut memory, &nodes[NEW]);
        assert_eq!(start_on(&mut restarted, &mut disks[NEW]), Ok(()));
        assert_eq!(restarted.core.state().role, Role::Outside);
        // Without a restart its bootstrapping goes on: it takes the group state that its host holds.
        assert_eq!(deliver(&mut nodes, NEW, HOST, &shown.bytes), Ok(()));
        settle_on(&mut nodes, &mut disks);
        assert_eq!(nodes[NEW].core.state().group_state_number, SHOWN);
    }
}

#[test]
fn nothing_but_the_packets_of_bootstrapping_is_taken_under_the_keys_of_an_exchange() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    let (code, _) = issue(&mut nodes[HOST], None);
    start(&mut nodes[NEW], &code);
    let bootstrap_packet = message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
    let contents = well_formed("packet_content");
    for (from, to, taken) in [(HOST, NEW, PacketKind::Bootstrap), (NEW, HOST, PacketKind::BootstrapAck)] {
        for (name, bytes) in &contents {
            let content = PacketContent::decode(bytes, first_suite()).unwrap();
            if content.kind() == taken {
                continue;
            }
            let packet = sealed_in_exchange(&mut nodes[from].core, &content);
            assert_eq!(deliver(&mut nodes, to, from, &packet), Err(Rule::PacketKindForKey), "{name}");
        }
    }
    // The bootstrapping goes on.
    assert_eq!(deliver(&mut nodes, NEW, HOST, &bootstrap_packet.bytes), Ok(()));
    settle_on(&mut nodes, &mut disks);
    assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
}

#[test]
fn a_key_of_an_exchange_that_fails_too_often_is_dropped() {
    for at_host in [false, true] {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _, _) = pair_on_disks(&mut memories, SHOWN);
        let (code, _) = issue(&mut nodes[HOST], None);
        start(&mut nodes[NEW], &code);
        let mut packet = message_of_bootstrapping(&mut nodes, HOST, MessageKind::Packet);
        let (from, to) = if at_host { (NEW, HOST) } else { (HOST, NEW) };
        if at_host {
            assert_eq!(deliver(&mut nodes, NEW, HOST, &packet.bytes), Ok(()));
            packet = message_of_bootstrapping(&mut nodes, NEW, MessageKind::Packet);
        }
        let mut broken = packet.bytes.clone();
        *broken.last_mut().unwrap() ^= FLIPPED_BIT;
        assert_eq!(deliver(&mut nodes, to, from, &broken), Err(Rule::PacketKey));
        let receiver = &mut nodes[to].core;
        let slot = receiver.exchange_slots().find(|slot| receiver.exchange_pointer(*slot).is_some()).unwrap();
        let keys = receiver.exchange_mut(slot).unwrap().keys.as_mut().unwrap();
        let limit = first_suite().lengths().failure_limit;
        keys.receive.as_mut().unwrap().failed = FailedOpenCounter::at(first_suite(), limit - 1);
        nodes[to].event_kinds();
        assert_eq!(deliver(&mut nodes, to, from, &broken), Err(Rule::FailedAuthenticationLimit));
        nodes[to].take_events();
        let device = nodes[from].device();
        assert_eq!(nodes[to].events, [Event::KeyDropped { device }]);
        assert_eq!(deliver(&mut nodes, to, from, &packet.bytes), Err(Rule::PacketKey), "the good one too");
    }
}

#[test]
fn a_new_device_keeps_its_session_past_any_lifetime() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, _, _) = pair_on_disks(&mut memories, SHOWN);
    let (code, _) = issue(&mut nodes[HOST], None);
    nodes[NEW].core.set_session_lifetime(LIFETIME).unwrap();
    start(&mut nodes[NEW], &code);
    store_all(&mut nodes[NEW]);
    let boot_count = nodes[NEW].core.state().boot_count;
    nodes[NEW].core.handle_timeout(START + LIFETIME_MILLISECONDS).unwrap();
    assert!(store_all(&mut nodes[NEW]).is_empty());
    assert_eq!(nodes[NEW].core.state().boot_count, boot_count);
}

#[test]
fn a_bootstrapped_device_announces_a_new_session_alone_when_its_session_ends() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    let boot_count = nodes[NEW].core.state().boot_count;
    nodes[NEW].core.set_session_lifetime(LIFETIME).unwrap();
    nodes[NEW].core.handle_timeout(START + LIFETIME_MILLISECONDS).unwrap();
    let (kinds, discarded) = settle_on(&mut nodes, &mut disks);
    assert_eq!((kinds[0], discarded), ((NEW, MessageKind::SessionAnnouncement), Vec::new()));
    assert_eq!(nodes[NEW].core.state().boot_count, boot_count + 1);
    assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
}

#[test]
fn a_new_device_past_its_last_boot_count_stops() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    let (code, _) = issue(&mut nodes[HOST], None);
    nodes[NEW].core.boot_count = u32::MAX;
    assert_eq!(nodes[NEW].core.start_bootstrapping(START, &code, PROPOSED_NAME), Err(Status::Stopped));
    assert_eq!(nodes[NEW].core.state().stop_reason, StopReason::BootCountExhausted);
    assert_eq!(settle_on(&mut nodes, &mut disks), (Vec::new(), Vec::new()));
}

#[test]
fn a_bootstrapped_device_holds_the_session_of_its_host_as_a_group_member_does() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, group) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    let earlier = nodes[HOST].core.state().boot_count;
    let device = nodes[HOST].device();
    // A later session of the host takes the place of the one held.
    nodes[HOST].core.start_session(START).unwrap();
    store_on(&mut nodes[HOST], &mut disks[HOST]);
    let announced = poll_message(&mut nodes[HOST].core).unwrap();
    assert_eq!(deliver(&mut nodes, NEW, HOST, &announced.bytes), Ok(()));
    let slot = nodes[NEW].core.peer_slot(device.as_bytes()).unwrap();
    let held = nodes[NEW].core.peer_table[slot].peer.as_ref().unwrap();
    assert_eq!((held.boot_count, held.pipe.keys.is_some()), (earlier + 1, false));
    poll_message(&mut nodes[NEW].core).unwrap();
    // An earlier session of the host gets back the announcement held.
    let private = device_private(&nodes[HOST].core);
    let mut session = session_in(&announced.bytes);
    session.boot_count = earlier;
    let behind = signed_with(&private, &group, &session);
    assert_eq!(deliver(&mut nodes, NEW, HOST, &behind), Err(Rule::Session));
    assert_sent_back(&mut nodes, NEW, HOST, earlier + 1);
    // Another session of the same boot count is evidence that the key of the host is copied.
    let other_key = nodes[NEW].core.areas.session_public.to_vec();
    session.boot_count = earlier + 1;
    session.session_key = &other_key[..first_suite().lengths().session_key];
    let copied = signed_with(&private, &group, &session);
    assert_eq!(deliver(&mut nodes, NEW, HOST, &copied), Ok(()));
    assert!(store_on(&mut nodes[NEW], &mut disks[NEW]).contains(&RecordKind::CopiedKeyEvidence));
    assert_eq!(nodes[NEW].core.state().role, Role::NewDevice);
}

#[test]
fn a_host_that_keeps_the_key_of_a_device_as_copied_holds_no_admission_request_of_it() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, group) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    assert!(disks[HOST].holds(RecordKind::AdmissionRequest));
    // Two sessions of the device under one boot count are evidence about its key.
    nodes[NEW].core.start_session(START).unwrap();
    store_on(&mut nodes[NEW], &mut disks[NEW]);
    let announced = poll_message(&mut nodes[NEW].core).unwrap();
    let mut session = session_in(&announced.bytes);
    let mut other_key = session.session_key.to_vec();
    *other_key.last_mut().unwrap() ^= FLIPPED_BIT;
    session.session_key = &other_key;
    let copied = signed_with(&device_private(&nodes[NEW].core), &group, &session);
    assert_eq!(deliver(&mut nodes, HOST, NEW, &announced.bytes), Ok(()));
    assert_eq!(deliver(&mut nodes, HOST, NEW, &copied), Ok(()));
    store_on(&mut nodes[HOST], &mut disks[HOST]);
    assert_eq!(nodes[HOST].core.admission_request(0), Err(Status::Empty));
    assert!(!disks[HOST].holds(RecordKind::AdmissionRequest));
    // Nor does a session it begins bring the device back.
    assert_eq!(deliver(&mut nodes, HOST, NEW, &announced.bytes), Err(Rule::CopiedKey));
}

/// A host, a device it bootstrapped and a group member.
const THREE: usize = 3;

#[test]
fn a_host_that_keeps_evidence_owes_none_to_a_device_it_bootstrapped() {
    let mut memories = memories(&bootstrap_config(), THREE);
    let (mut nodes, group) = host_new_and_member(&mut memories);
    bootstrap(&mut nodes, NEW);
    let new = nodes[NEW].device();
    let slot = nodes[HOST].core.peer_slot(new.as_bytes()).unwrap();
    let pipe_of_new = |nodes: &[Node<'_>]| nodes[HOST].core.peer_table[slot].peer.as_ref().unwrap().pipe.keys.is_some();
    assert!(pipe_of_new(&nodes));
    // Two sessions of the group member under one boot count are evidence about its key.
    nodes[OTHER].core.start_session(START).unwrap();
    store_all(&mut nodes[OTHER]);
    let announced = poll_message(&mut nodes[OTHER].core).unwrap();
    let mut session = session_in(&announced.bytes);
    let mut other_key = session.session_key.to_vec();
    *other_key.last_mut().unwrap() ^= FLIPPED_BIT;
    session.session_key = &other_key;
    let copied = signed_with(&device_private(&nodes[OTHER].core), &group, &session);
    let evidence = evidence_of(&group, &nodes[OTHER].public, &announced.bytes, &copied);
    assert_eq!(deliver(&mut nodes, HOST, OTHER, &evidence), Ok(()));
    // The host keeps it, revokes the line and certifies again. The new device has no line in the group
    // state and exchanges packets with no group member: nothing fails as the host sends, and it goes on.
    settle_all(&mut nodes);
    let member = nodes[OTHER].device();
    let line = nodes[HOST].core.hosted_line_of(member.as_bytes()).unwrap();
    assert_eq!(nodes[HOST].core.hosted_marks_of(line), (false, true));
    assert_eq!((nodes[HOST].core.state().role, pipe_of_new(&nodes)), (Role::Host, true));
    assert!(nodes[HOST].core.peer_table[slot].peer.as_ref().unwrap().evidence_from.is_none());
}

#[test]
fn a_bootstrapped_device_sends_no_transfer_and_does_nothing_of_a_host() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    let (host, new) = (nodes[HOST].device(), nodes[NEW].device());
    for (node, other, status) in [(NEW, host, Status::NotReady), (HOST, new, Status::NotPermitted)] {
        let opened = nodes[node].core.open_transfer(START, other.as_bytes(), TRANSFER_LENGTH, PROTOCOL);
        assert_eq!(opened.err(), Some(status));
    }
    let core = &mut nodes[NEW].core;
    // What this device lacks is told before what the transfer does, and also of a device it does not know.
    let sent = core.send_data(START, host.as_bytes(), NO_TRANSFER, FIRST_PACKET, true, &[]);
    assert_eq!(sent.err(), Some(Status::NotReady));
    let opened = core.open_transfer(START, &vec![UNKNOWN_BYTE; host.as_bytes().len()], TRANSFER_LENGTH, PROTOCOL);
    assert_eq!(opened.err(), Some(Status::NotReady));
    assert_eq!(core.suspend_member(START, host.as_bytes()), Err(Status::NotHost));
    assert_eq!(core.cancel_suspension(START, host.as_bytes()), Err(Status::NotHost));
    assert_eq!(core.certify_group_state(START), Err(Status::NotHost));
}

#[test]
fn a_host_that_comes_to_name_the_device_makes_it_a_group_member() {
    let mut memories = memories(&bootstrap_config(), PAIR);
    let mut again = Memory::new(&bootstrap_config(), 0);
    let (mut nodes, mut disks, _) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    nodes[NEW].event_kinds();
    let naming = naming_new_device(&nodes, NAMING);
    disks[HOST].put(naming.host_records(), &bootstrap_config());
    nodes[HOST] = disks[HOST].restart(&mut again, &nodes[HOST]);
    start_on(&mut nodes[HOST], &mut disks[HOST]).unwrap();
    settle_on(&mut nodes, &mut disks);
    let state = nodes[NEW].core.state();
    assert_eq!((state.role, state.group_state_number, state.ready), (Role::Member, NAMING, true));
    assert!(!disks[HOST].holds(RecordKind::AdmissionRequest));
    assert!(!disks[NEW].holds(RecordKind::ShownGroupState));
    assert!(nodes[NEW].events.iter().any(|event| event.kind() == EVENT_KIND_GROUP_STATE_ACCEPTED));
}

#[test]
fn a_host_after_the_group_closure_bootstraps_no_device_and_reports_its_codes_closed() {
    let mut memories = memories(&bootstrap_config(), PAIR + 1);
    let (mut nodes, mut disks, group) = pair_on_disks(&mut memories, SHOWN);
    bootstrap_on(&mut nodes, &mut disks);
    let (code, code_id) = issue(&mut nodes[HOST], None);
    closed_codes(&mut nodes[HOST]);
    assert_eq!(deliver(&mut nodes, HOST, HOST, &group.group_closure()), Ok(()));
    store_on(&mut nodes[HOST], &mut disks[HOST]);
    assert_eq!(nodes[HOST].core.state().role, Role::HostAfterClosure);
    // Its functions.
    let host = &mut nodes[HOST].core;
    let mut out = vec![0; code.len()];
    assert_eq!(host.issue_bootstrapping_code(START, VALID_SECONDS, None, &mut out), Err(Status::GroupClosed));
    assert_eq!(host.accept_bootstrapping_code(START, VALID_SECONDS, &code), Err(Status::GroupClosed));
    assert_eq!(host.admission_request(0), Err(Status::WrongState));
    assert_eq!(host.drop_admission_request(&[]), Err(Status::WrongState));
    // A new device with its open code, and the one it bootstrapped before.
    start(&mut nodes[OTHER], &code);
    store_on(&mut nodes[OTHER], &mut disks[OTHER]);
    let announced = poll_message(&mut nodes[OTHER].core).unwrap();
    assert_eq!(deliver(&mut nodes, HOST, OTHER, &announced.bytes), Err(Rule::GroupClosed));
    nodes[NEW].core.start_session(START).unwrap();
    store_on(&mut nodes[NEW], &mut disks[NEW]);
    let session = poll_message(&mut nodes[NEW].core).unwrap();
    assert_eq!(deliver(&mut nodes, HOST, NEW, &session.bytes), Err(Rule::LineNotHeld));
    // The code closes at its time all the same.
    let end = nodes[HOST].core.poll_deadline().unwrap().unwrap();
    nodes[HOST].core.handle_timeout(end).unwrap();
    assert_eq!(closed_codes(&mut nodes[HOST]), [(code_id, CodeCloseReason::TimePassed)]);
}

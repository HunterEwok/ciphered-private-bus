// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of messages longer than the area for messages received: a `HostLine` and a group
//! state update packet whose owner key updates are read one link at a time as the parts come
//! (format 7.4, 9.7, 9.10, 13.3).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::config::Config;
use super::events::EVENT_KIND_STOPPED;
use super::names::{KeyLocation, Rule, StopReason};
use super::unit_chain::{
    FIRST_LINE, HOST_LINE_LIST, LIST_LENGTH, UPDATE_LIST, assert_moved, assert_unmoved, epochs, host_line_with,
    links_of, ready_nodes_with, with_links, write_records,
};
use super::unit_group_support::TestGroup;
use super::unit_packets_support::{device_private, sealed_bytes_by};
use super::unit_pipes_support::*;
use super::unit_session_support::{confirm_records, poll_message};
use super::unit_state::{anyone, host_line_message, state_limits, update_with};
use super::unit_support::*;
use crate::codec::{MESSAGE_HEADER_LENGTH, MessageKind, OWN_MINOR_VERSION, PACKET_HEADER_LENGTH};
use crate::limits::FailedOpenCounter;
use crate::status::Status;

/// A link past those that fill the area for messages.
const LINK_PAST: usize = 1;
/// Bytes of the parts a message comes in: longer than a header, and no divisor of a link.
const PART: usize = 1009;
/// Bytes of a transfer a link's length field leaves out or claims past the message.
const LENGTH_STEP: u32 = 1;
/// A byte no kind of message has.
const UNKNOWN_KIND: u8 = 0xEE;
/// The kind and the first byte of the length in a message header.
const KIND_PLACE: usize = 2;
const LENGTH_PLACE: usize = 3;
/// The length and the application protocol of a transfer.
const ONE_PACKET: u32 = 1;
const PROTOCOL: u16 = 0x0C0A;

/// The configuration of the tests: of one suite, so that the area for messages is not far longer
/// than the messages of the suite.
fn one_suite_config() -> Config {
    Config::new(&[first_suite()], state_limits(), KeyLocation::InLibrary, 0).unwrap()
}

/// The links whose owner key updates alone are longer than the area for messages of a core.
fn links_past_the_area() -> usize {
    let mut memories = memories(&one_suite_config(), DEVICES);
    let nodes = nodes_in(&mut memories, one_suite_config());
    let link = links_of(&epochs(&nodes, 1))[0].len();
    nodes[FIRST].core.areas.message_in.len().div_ceil(link).saturating_add(LINK_PAST)
}

/// The nodes and groups of [`ready_nodes_with`] with more epochs than the area holds links of.
fn far_behind(memories: &mut [Memory]) -> (Vec<Node<'_>>, Vec<TestGroup>) {
    ready_nodes_with(memories, one_suite_config(), links_past_the_area())
}

/// Gives `message` from anyone in parts of `part` bytes; returns what the last part gave.
fn give_in_parts(core: &mut Core<'_>, message: &[u8], part: usize) -> Result<(), Status> {
    assert!(message.len() > core.areas.message_in.len(), "the message is longer than the area");
    let length = u64::try_from(message.len()).unwrap();
    let mut result = Ok(());
    for (offset, bytes) in (0..).step_by(part).zip(message.chunks(part)) {
        assert!(result.is_ok(), "only the last part has an outcome");
        result = core.receive(MESSAGE_TIME, &anyone(), length, offset, bytes);
    }
    assert!(core.areas.message_in.iter().all(|byte| *byte == 0), "nothing of it is kept");
    assert!(core.long_message.is_none() && core.failed_link.is_none());
    result
}

/// `content` sealed by the host for the first group member, however long it is.
fn sealed_long(nodes: &mut [Node<'_>], content: &[u8]) -> Vec<u8> {
    let receiver = nodes[FIRST].device();
    sealed_bytes_by(&mut nodes[HOST].core, &receiver, content)
}

/// The `HostLine` that brings the first group member through `groups`.
fn long_host_line(groups: &[TestGroup]) -> Vec<u8> {
    host_line_with(&host_line_message(groups.last().unwrap(), FIRST_LINE), &links_of(groups))
}

/// The content of the update packet that brings the first group member through `groups`.
fn long_update(nodes: &[Node<'_>], groups: &[TestGroup]) -> Vec<u8> {
    let host_private = device_private(&nodes[HOST].core);
    with_links(&update_with(&host_private, groups.last().unwrap(), FIRST, |_| ()), UPDATE_LIST, &links_of(groups))
}

/// `message` is refused by `rule` in parts of every kind, and nothing of it stays.
fn assert_refused(nodes: &mut [Node<'_>], message: &[u8], rule: Rule) {
    for part in [message.len(), PART] {
        assert_eq!(give_in_parts(&mut nodes[FIRST].core, message, part), Err(Status::Discarded));
        assert_eq!(discarded_by(&nodes[FIRST].core), rule);
        assert_unmoved(nodes);
    }
}

#[test]
fn a_host_line_longer_than_the_area_is_read_link_by_link() {
    // Whole, in parts, and with a header that comes byte by byte.
    for part in [usize::MAX, PART, 1] {
        let mut memories = memories(&one_suite_config(), DEVICES);
        let (mut nodes, groups) = far_behind(&mut memories);
        let message = long_host_line(&groups);
        give_in_parts(&mut nodes[FIRST].core, &message, part.min(message.len())).unwrap();
        write_records(&mut nodes[FIRST].core);
        assert_moved(&mut nodes[FIRST], groups.last().unwrap());
    }
}

#[test]
fn an_update_packet_longer_than_the_area_is_opened_as_its_parts_come() {
    for part in [usize::MAX, PART, 1] {
        let mut memories = memories(&one_suite_config(), DEVICES);
        let (mut nodes, groups) = far_behind(&mut memories);
        let content = long_update(&nodes, &groups);
        let packet = sealed_long(&mut nodes, &content);
        give_in_parts(&mut nodes[FIRST].core, &packet, part.min(packet.len())).unwrap();
        write_records(&mut nodes[FIRST].core);
        assert_moved(&mut nodes[FIRST], groups.last().unwrap());
    }
}

#[test]
fn a_long_host_line_whose_chain_or_group_state_fails_is_refused_whole() {
    let mut memories = memories(&one_suite_config(), DEVICES);
    let (mut nodes, groups) = far_behind(&mut memories);
    let last = groups.last().unwrap();
    let links = links_of(&groups);
    let of = |links: &[Vec<u8>], group: &TestGroup| host_line_with(&host_line_message(group, FIRST_LINE), links);
    let mut broken = links.clone();
    *broken[1].last_mut().unwrap() ^= 1;
    // The first check that fails names the message, though a later link leads nowhere either.
    assert_refused(&mut nodes, &of(&broken, last), Rule::Signature);
    let mut swapped = links.clone();
    swapped.swap(0, 1);
    assert_refused(&mut nodes, &of(&swapped, last), Rule::Epoch);
    // The chain leads past the group state.
    assert_refused(&mut nodes, &of(&links, &groups[groups.len() - 2]), Rule::Epoch);
    let mut unsigned = last.clone();
    *unsigned.state.last_mut().unwrap() ^= 1;
    assert_refused(&mut nodes, &of(&links, &unsigned), Rule::Signature);
    // A message that breaks a rule of reading is named by it, also after a link that failed.
    let mut unread = of(&broken, last);
    unread.pop();
    let length = u32::try_from(unread.len() - MESSAGE_HEADER_LENGTH).unwrap();
    unread[LENGTH_PLACE..MESSAGE_HEADER_LENGTH].copy_from_slice(&length.to_be_bytes());
    assert_refused(&mut nodes, &unread, Rule::Malformed);
    // It is still taken after them.
    give_in_parts(&mut nodes[FIRST].core, &of(&links, last), PART).unwrap();
}

#[test]
fn a_long_list_that_breaks_a_rule_of_reading_is_refused_by_it() {
    let mut memories = memories(&one_suite_config(), DEVICES);
    let (mut nodes, groups) = far_behind(&mut memories);
    let whole = long_host_line(&groups);
    let first_link = HOST_LINE_LIST + LIST_LENGTH;
    let list = u32::from_be_bytes(whole[HOST_LINE_LIST..first_link].try_into().unwrap());
    let changed = |place: usize, bytes: &[u8]| {
        let mut message = whole.clone();
        message[place..place + bytes.len()].copy_from_slice(bytes);
        message
    };
    // A list longer than the message, and one that ends within its last link.
    let past = u32::try_from(whole.len()).unwrap();
    assert_refused(&mut nodes, &changed(HOST_LINE_LIST, &past.to_be_bytes()), Rule::Malformed);
    assert_refused(&mut nodes, &changed(HOST_LINE_LIST, &(list - LENGTH_STEP).to_be_bytes()), Rule::Length);
    // A list that ends within the header of its last link.
    let links = links_of(&groups);
    let header_cut = list - u32::try_from(links.last().unwrap().len()).unwrap() + LENGTH_STEP;
    assert_refused(&mut nodes, &changed(HOST_LINE_LIST, &header_cut.to_be_bytes()), Rule::Length);
    // A link of another kind, of a kind unknown, and one longer than its fields in this version.
    assert_refused(
        &mut nodes,
        &changed(first_link + KIND_PLACE, &[MessageKind::GroupClosure.value()]),
        Rule::Malformed,
    );
    assert_refused(&mut nodes, &changed(first_link + KIND_PLACE, &[UNKNOWN_KIND]), Rule::UnknownKind);
    let mut longer = links;
    longer[0].push(0);
    let length = u32::try_from(longer[0].len() - MESSAGE_HEADER_LENGTH).unwrap();
    longer[0][LENGTH_PLACE..MESSAGE_HEADER_LENGTH].copy_from_slice(&length.to_be_bytes());
    let message = host_line_with(&host_line_message(groups.last().unwrap(), FIRST_LINE), &longer);
    assert_refused(&mut nodes, &message, Rule::Malformed);
}

#[test]
fn a_link_of_another_kind_longer_than_the_area_is_malformed() {
    let mut memories = memories(&one_suite_config(), DEVICES);
    let (mut nodes, groups) = far_behind(&mut memories);
    let area = nodes[FIRST].core.areas.message_in.len();
    let mut link = links_of(&groups)[0].clone();
    link[KIND_PLACE] = MessageKind::GroupClosure.value();
    link.extend(vec![0; area]);
    let length = u32::try_from(link.len() - MESSAGE_HEADER_LENGTH).unwrap();
    link[LENGTH_PLACE..MESSAGE_HEADER_LENGTH].copy_from_slice(&length.to_be_bytes());
    let last = host_line_message(groups.last().unwrap(), FIRST_LINE);
    assert_refused(&mut nodes, &host_line_with(&last, &[link]), Rule::Malformed);
}

#[test]
fn a_long_packet_of_an_unknown_kind_is_refused_as_one_whatever_the_core_writes() {
    let mut memories = memories(&one_suite_config(), DEVICES);
    let (mut nodes, groups) = far_behind(&mut memories);
    let mut content = long_update(&nodes, &groups);
    content[0] = UNKNOWN_KIND;
    let packet = sealed_long(&mut nodes, &content);
    assert_refused(&mut nodes, &packet, Rule::UnknownKind);
    // One that fails is told of nothing but its tag.
    let mut failing = sealed_long(&mut nodes, &content);
    *failing.last_mut().unwrap() ^= 1;
    let core = &mut nodes[FIRST].core;
    assert_eq!(give_in_parts(core, &failing, PART), Err(Status::Discarded));
    assert_eq!(discarded_by(core), Rule::PacketKey);
    // A change of the group being written keeps the core from reading its list, not its kind.
    let packet = sealed_long(&mut nodes, &content);
    let core = &mut nodes[FIRST].core;
    give(core, &anyone(), &groups[0].owner_key_update(&groups[1])).unwrap();
    assert!(core.group_records.next_group.is_some());
    assert_eq!(give_in_parts(core, &packet, PART), Err(Status::Discarded));
    assert_eq!(discarded_by(core), Rule::UnknownKind);
}

#[test]
fn a_length_past_its_list_or_message_is_refused_though_the_area_is_shorter() {
    let mut memories = memories(&one_suite_config(), DEVICES);
    let (mut nodes, groups) = far_behind(&mut memories);
    let area = nodes[FIRST].core.areas.message_in.len();
    let last = host_line_message(groups.last().unwrap(), FIRST_LINE);
    let length = |bytes: usize| u32::try_from(bytes).unwrap().to_be_bytes();
    // One link that says it is longer than the area, and as many bytes after it.
    let mut link = links_of(&groups)[0].clone();
    link[LENGTH_PLACE..MESSAGE_HEADER_LENGTH].copy_from_slice(&length(area + area));
    let mut message = host_line_with(&last, &[link]);
    message[1] = OWN_MINOR_VERSION + 1;
    message.extend(vec![0; area]);
    let whole = length(message.len() - MESSAGE_HEADER_LENGTH);
    message[LENGTH_PLACE..MESSAGE_HEADER_LENGTH].copy_from_slice(&whole);
    let list_field = HOST_LINE_LIST..HOST_LINE_LIST + LIST_LENGTH;
    // It is longer than the list; so is the list than the message; and the list ends within the
    // header of the link.
    assert_refused(&mut nodes, &message, Rule::Length);
    for (listed, rule) in [(message.len() + area + area, Rule::Malformed), (MESSAGE_HEADER_LENGTH - 1, Rule::Length)] {
        message[list_field.clone()].copy_from_slice(&length(listed));
        assert_refused(&mut nodes, &message, rule);
    }
}

#[test]
fn a_link_or_a_rest_longer_than_the_area_is_past_its_capacity() {
    let mut memories = memories(&one_suite_config(), DEVICES);
    let (mut nodes, groups) = far_behind(&mut memories);
    let area = nodes[FIRST].core.areas.message_in.len();
    let last = host_line_message(groups.last().unwrap(), FIRST_LINE);
    // One link of a later minor version with a tail as long as the area.
    let mut link = links_of(&groups)[0].clone();
    link[1] = OWN_MINOR_VERSION + 1;
    link.extend(vec![0; area]);
    let length = u32::try_from(link.len() - MESSAGE_HEADER_LENGTH).unwrap();
    link[LENGTH_PLACE..MESSAGE_HEADER_LENGTH].copy_from_slice(&length.to_be_bytes());
    assert_refused(&mut nodes, &host_line_with(&last, &[link]), Rule::Capacity);
    // A tail of the message itself as long as the area, after the links.
    let mut message = long_host_line(&groups);
    message[1] = OWN_MINOR_VERSION + 1;
    message.extend(vec![0; area]);
    let length = u32::try_from(message.len() - MESSAGE_HEADER_LENGTH).unwrap();
    message[LENGTH_PLACE..MESSAGE_HEADER_LENGTH].copy_from_slice(&length.to_be_bytes());
    assert_refused(&mut nodes, &message, Rule::Capacity);
}

#[test]
fn a_long_packet_that_does_not_open_counts_against_its_key() {
    let mut memories = memories(&one_suite_config(), DEVICES);
    let (mut nodes, groups) = far_behind(&mut memories);
    let content = long_update(&nodes, &groups);
    let packet = sealed_long(&mut nodes, &content);
    let host = nodes[HOST].device();
    let failures = |nodes: &[Node<'_>]| {
        let core = &nodes[FIRST].core;
        let slot = core.peer_slot(host.as_bytes()).unwrap();
        let keys = core.peer_table[slot].peer.as_ref().unwrap().pipe.keys.as_ref().unwrap();
        format!("{:?}", keys.receive.as_ref().unwrap().failed)
    };
    let before = failures(&nodes);
    for changed in [packet.len() - 1, PACKET_HEADER_LENGTH, packet.len() / 2] {
        let mut broken = packet.clone();
        broken[changed] ^= 1;
        assert_eq!(give_in_parts(&mut nodes[FIRST].core, &broken, PART), Err(Status::Discarded));
        assert_eq!(discarded_by(&nodes[FIRST].core), Rule::PacketKey);
        assert_unmoved(&mut nodes);
    }
    assert_ne!(failures(&nodes), before, "each is counted (format 9.10)");
    // A pointer that names no key is counted against none.
    let counted = failures(&nodes);
    let mut other = packet.clone();
    other[MESSAGE_HEADER_LENGTH] ^= 1;
    assert_eq!(give_in_parts(&mut nodes[FIRST].core, &other, PART), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::PacketKey);
    assert_eq!(failures(&nodes), counted);
    // The packet itself still opens.
    give_in_parts(&mut nodes[FIRST].core, &packet, PART).unwrap();
}

#[test]
fn a_long_packet_that_does_not_open_counts_against_the_key_of_the_host_alone() {
    let mut memories = memories(&one_suite_config(), DEVICES);
    let (mut nodes, groups) = far_behind(&mut memories);
    let content = long_update(&nodes, &groups);
    let mut packet = sealed_long(&mut nodes, &content);
    *packet.last_mut().unwrap() ^= 1;
    let [host, other] = [HOST, SECOND].map(|node| nodes[node].device());
    let member = &mut nodes[FIRST].core;
    let [of_host, of_other] = [host, other].map(|device| member.peer_slot(device.as_bytes()).unwrap());
    let pointer = *receiving_key(member, of_host).keys.key_pointer();
    receiving_key(member, of_other).keys.set_key_pointer_for_tests(pointer);
    let failed = |core: &mut Core<'_>, slot| format!("{:?}", receiving_key(core, slot).failed);
    let before = [of_host, of_other].map(|slot| failed(member, slot));
    assert_eq!(give_in_parts(member, &packet, PART), Err(Status::Discarded));
    assert_eq!(discarded_by(member), Rule::PacketKey);
    assert_ne!(failed(member, of_host), before[0]);
    assert_eq!(failed(member, of_other), before[1], "the packet was not tried under this key");
}

#[test]
fn a_stopped_device_says_so_of_a_message_longer_than_the_area_too() {
    let mut memories = memories(&one_suite_config(), DEVICES);
    let (mut nodes, groups) = far_behind(&mut memories);
    let content = long_update(&nodes, &groups);
    let messages = [long_host_line(&groups), sealed_long(&mut nodes, &content)];
    let core = &mut nodes[FIRST].core;
    core.stop(StopReason::Removed).unwrap();
    for message in &messages {
        assert_eq!(give_in_parts(core, message, PART), Err(Status::Discarded));
        assert_eq!(discarded_by(core), Rule::Stopped);
    }
}

#[test]
fn a_link_longer_than_its_list_breaks_the_same_rule_in_a_message_of_any_length() {
    let mut memories = memories(&one_suite_config(), DEVICES);
    let (mut nodes, groups) = far_behind(&mut memories);
    let last = groups.last().unwrap();
    let links = links_of(&groups);
    let last_link = links.last().unwrap();
    // The length of the link past its list; the same in a link of another kind and of another suite; and a
    // list that ends within the header of the link.
    let past = u32::try_from(last_link.len() - MESSAGE_HEADER_LENGTH).unwrap() + LENGTH_STEP;
    let longer = [&last_link[..LENGTH_PLACE], &past.to_be_bytes(), &last_link[MESSAGE_HEADER_LENGTH..]].concat();
    let (mut other_kind, mut other_suite) = (longer.clone(), longer.clone());
    other_kind[KIND_PLACE] = MessageKind::GroupClosure.value();
    other_suite[MESSAGE_HEADER_LENGTH + 1] ^= 1;
    let cut = last_link[..LENGTH_PLACE].to_vec();
    let changed =
        [(longer, Rule::Length), (other_kind, Rule::Malformed), (other_suite, Rule::CipherSuite), (cut, Rule::Length)];
    for (link, rule) in changed {
        for before in [0, links.len()] {
            let links = [&links[..before], core::slice::from_ref(&link)].concat();
            let message = host_line_with(&host_line_message(last, FIRST_LINE), &links);
            assert_eq!(give(&mut nodes[FIRST].core, &anyone(), &message), Err(Status::Discarded));
            assert_eq!(discarded_by(&nodes[FIRST].core), rule, "after {before} links");
        }
    }
}

/// The receiving key of the pipe of slot `slot`.
fn receiving_key<'a>(core: &'a mut Core<'_>, slot: usize) -> &'a mut super::peers::ReceiveKey {
    let keys = core.peer_table[slot].peer.as_mut().unwrap().pipe.keys.as_mut().unwrap();
    keys.receive.as_mut().unwrap()
}

#[test]
fn a_long_packet_opens_under_the_key_of_the_host_whichever_other_key_has_its_pointer() {
    let mut memories = memories(&one_suite_config(), DEVICES);
    let (mut nodes, groups) = far_behind(&mut memories);
    let content = long_update(&nodes, &groups);
    let packet = sealed_long(&mut nodes, &content);
    let [host, other] = [HOST, SECOND].map(|node| nodes[node].device());
    let member = &mut nodes[FIRST].core;
    let [of_host, of_other] = [host, other].map(|device| member.peer_slot(device.as_bytes()).unwrap());
    // The pipe with the other group member stands before that with the host and has its pointer.
    assert!(of_other < of_host);
    let pointer = *receiving_key(member, of_host).keys.key_pointer();
    receiving_key(member, of_other).keys.set_key_pointer_for_tests(pointer);
    let failed =
        |core: &mut Core<'_>| [of_other, of_host].map(|slot| format!("{:?}", receiving_key(core, slot).failed));
    let before = failed(member);
    give_in_parts(member, &packet, PART).unwrap();
    assert_eq!(failed(member), before, "it counts against neither key");
    write_records(member);
    assert_moved(&mut nodes[FIRST], groups.last().unwrap());
}

#[test]
fn a_long_packet_with_more_text_than_its_key_opens_is_discarded_as_its_last_part_comes() {
    let mut memories = memories(&one_suite_config(), DEVICES);
    let (mut nodes, groups) = far_behind(&mut memories);
    let content = long_update(&nodes, &groups);
    let packet = sealed_long(&mut nodes, &content);
    let length = u64::try_from(packet.len()).unwrap();
    let core = &mut nodes[FIRST].core;
    let mut parts = (0..).step_by(PART).zip(packet.chunks(PART));
    let (offset, first) = parts.next().unwrap();
    core.receive(MESSAGE_TIME, &anyone(), length, offset, first).unwrap();
    core.end_text_of_long_packet();
    // No part before the last one has an outcome, and the last one says that the packet is malformed, as
    // one longer than any packet of its suite is (format 9.2).
    let outcomes: Vec<_> =
        parts.map(|(offset, part)| core.receive(MESSAGE_TIME, &anyone(), length, offset, part)).collect();
    let (last, before) = outcomes.split_last().unwrap();
    assert!(before.iter().all(|outcome| *outcome == Ok(())), "{before:?}");
    assert_eq!((*last, discarded_by(core)), (Err(Status::Discarded), Rule::Malformed));
    assert!(core.areas.message_in.iter().all(|byte| *byte == 0) && core.long_message.is_none());
    assert_unmoved(&mut nodes);
    // The packet itself still opens.
    give_in_parts(&mut nodes[FIRST].core, &packet, PART).unwrap();
}

/// What node `node` logs, sends, writes and reports now, in the form a test compares.
fn left_by(nodes: &mut [Node<'_>], node: usize) -> String {
    let core = &mut nodes[node].core;
    let logged: Vec<_> = core::iter::from_fn(|| core.poll_log().unwrap()).collect();
    let sent: Vec<_> = core::iter::from_fn(|| poll_message(core)).map(|sent| (sent.destination, sent.bytes)).collect();
    let written: Vec<_> = core::iter::from_fn(|| poll_record(core)).map(|polled| (polled.kind, polled.bytes)).collect();
    format!("{logged:?} {sent:?} {written:?} {:?} {:?}", nodes[node].event_kinds(), nodes[node].core.state())
}

/// A change of the content of a packet.
type Change = fn(&mut Vec<u8>);
/// A byte of the header of the first owner key update.
const WITHIN_THE_FIRST_LINK: usize = UPDATE_LIST + LIST_LENGTH + 1;

/// What the first group member does with a long update packet with a wrong tag, whose content `change`
/// changed, and then what the group does in its next steps; without a packet, only the latter.
fn after_a_wrong_tag(change: Option<Change>) -> (String, String) {
    let mut memories = memories(&one_suite_config(), DEVICES);
    let (mut nodes, groups) = far_behind(&mut memories);
    let mut content = long_update(&nodes, &groups);
    if let Some(change) = change {
        change(&mut content);
    }
    let mut packet = sealed_long(&mut nodes, &content);
    left_by(&mut nodes, FIRST);
    if change.is_some() {
        *packet.last_mut().unwrap() ^= 1;
        assert_eq!(give_in_parts(&mut nodes[FIRST].core, &packet, PART), Err(Status::Discarded));
        assert_eq!(discarded_by(&nodes[FIRST].core), Rule::PacketKey);
        assert_unmoved(&mut nodes);
    }
    let at_once = left_by(&mut nodes, FIRST);
    let second = nodes[SECOND].device();
    nodes[FIRST].core.open_transfer(MESSAGE_TIME, second.as_bytes(), ONE_PACKET, PROTOCOL).unwrap();
    let mut later = left_by(&mut nodes, FIRST);
    nodes[FIRST].core.start_session(MESSAGE_TIME).unwrap();
    confirm_records(&mut nodes[FIRST].core);
    later.push_str(&left_by(&mut nodes, FIRST));
    (at_once, later)
}

#[test]
fn a_long_packet_with_a_wrong_tag_shows_nothing_of_its_content() {
    // As the host made it, with a wrong certificate at its end, with a first owner key update of an unknown
    // form, and of another kind.
    let changes: [Change; 4] = [
        |_| (),
        |content| *content.last_mut().unwrap() ^= 1,
        |content| content[WITHIN_THE_FIRST_LINK] ^= 1,
        |content| content[0] = crate::codec::PacketKind::Certificate.value(),
    ];
    let (_, undisturbed) = after_a_wrong_tag(None);
    let outcomes = changes.map(|change| after_a_wrong_tag(Some(change)));
    for (at_once, later) in &outcomes {
        assert_eq!(*at_once, outcomes[0].0, "what is logged, sent, written and reported does not tell the content");
        assert_eq!(*later, undisturbed, "the group goes on as if it had not come");
    }
}

#[test]
fn a_long_packet_of_another_kind_or_with_a_failing_chain_is_refused_whole() {
    let mut memories = memories(&one_suite_config(), DEVICES);
    let (mut nodes, groups) = far_behind(&mut memories);
    let content = long_update(&nodes, &groups);
    let mut other = content.clone();
    other[0] = crate::codec::PacketKind::Certificate.value();
    let mut chain = content.clone();
    let within_the_first_link = UPDATE_LIST + LIST_LENGTH + links_of(&groups)[0].len() - 1;
    chain[within_the_first_link] ^= 1;
    let mut unread = content;
    unread.pop();
    for (content, rule) in [(&other, Rule::Capacity), (&chain, Rule::Signature), (&unread, Rule::Length)] {
        let packet = sealed_long(&mut nodes, content);
        assert_refused(&mut nodes, &packet, rule);
    }
}

#[test]
fn a_long_message_ends_with_what_it_depends_on() {
    let mut memories = memories(&one_suite_config(), DEVICES);
    let (mut nodes, groups) = far_behind(&mut memories);
    let host_line = long_host_line(&groups);
    let content = long_update(&nodes, &groups);
    let packet = sealed_long(&mut nodes, &content);
    let host = nodes[HOST].device();
    let give_half = |core: &mut Core<'_>, message: &[u8]| {
        let half = message.len() / 2;
        let length = u64::try_from(message.len()).unwrap();
        core.receive(MESSAGE_TIME, &anyone(), length, 0, &message[..half]).unwrap();
        half
    };
    let give_rest = |core: &mut Core<'_>, message: &[u8], half: usize| {
        let length = u64::try_from(message.len()).unwrap();
        core.receive(MESSAGE_TIME, &anyone(), length, u64::try_from(half).unwrap(), &message[half..])
    };
    // Another message takes its place, and no Group it reached stays.
    let core = &mut nodes[FIRST].core;
    give_half(core, &host_line);
    assert!(core.group_records.next_group.is_some());
    give(core, &anyone(), &host_line[..MESSAGE_HEADER_LENGTH]).unwrap_err();
    assert_unmoved(&mut nodes);
    // A message as long begins anew.
    let core = &mut nodes[FIRST].core;
    give_half(core, &host_line);
    let half = give_half(core, &packet);
    // The pipe its key belongs to ends.
    let slot = core.peer_slot(host.as_bytes()).unwrap();
    core.end_pipe(slot);
    assert_eq!(core.group_records.next_group, None);
    assert_eq!(give_rest(core, &packet, half), Err(Status::Discarded));
    assert_eq!(discarded_by(core), Rule::PacketKey);
}

#[test]
fn no_long_message_is_read_while_a_change_of_the_group_is_written() {
    let mut memories = memories(&one_suite_config(), DEVICES);
    let (mut nodes, groups) = far_behind(&mut memories);
    // Neither a chain from the Group held nor one from the Group being written is followed.
    let mut messages = Vec::new();
    for groups in [&groups[..], &groups[1..]] {
        messages.push(long_host_line(groups));
        let content = long_update(&nodes, groups);
        messages.push(sealed_long(&mut nodes, &content));
    }
    let core = &mut nodes[FIRST].core;
    give(core, &anyone(), &groups[0].owner_key_update(&groups[1])).unwrap();
    assert!(core.group_records.next_group.is_some());
    let reached = core.areas.next_group.to_vec();
    for message in &messages {
        assert_eq!(give_in_parts(core, message, PART), Err(Status::Discarded));
        assert_eq!(discarded_by(core), Rule::Capacity);
        assert_eq!(core.areas.next_group, reached, "the Group being written stays");
    }
}

#[test]
fn a_long_packet_waits_for_room_for_what_its_failure_reports() {
    let mut memories = memories(&one_suite_config(), DEVICES);
    let (mut nodes, groups) = far_behind(&mut memories);
    let content = long_update(&nodes, &groups);
    let packet = sealed_long(&mut nodes, &content);
    let slot = slot_of(&nodes[FIRST].core, &nodes[HOST].device());
    let core = &mut nodes[FIRST].core;
    // One failure more drops the key, which is reported.
    let suite = core.group.unwrap().suite;
    let keys = core.peer_table[slot].peer.as_mut().unwrap().pipe.keys.as_mut().unwrap();
    keys.receive.as_mut().unwrap().failed = FailedOpenCounter::at(suite, suite.lengths().failure_limit - 1);
    fill_events(core);
    assert_eq!(give_in_parts(core, &packet, PART), Err(Status::Discarded));
    assert_eq!(discarded_by(core), Rule::Capacity);
    assert_eq!(core.group_records.next_group, None);
    while core.poll_event().unwrap().is_some() {}
    give_in_parts(core, &packet, PART).unwrap();
}

#[test]
fn nothing_of_a_long_packet_already_refused_stays_in_the_area() {
    let mut memories = memories(&one_suite_config(), DEVICES);
    let (mut nodes, groups) = far_behind(&mut memories);
    let mut content = long_update(&nodes, &groups);
    content[0] = crate::codec::PacketKind::Certificate.value();
    let packet = sealed_long(&mut nodes, &content);
    let core = &mut nodes[FIRST].core;
    let length = u64::try_from(packet.len()).unwrap();
    for (offset, part) in (0..).step_by(PART).zip(packet[..packet.len() / 2].chunks(PART)) {
        core.receive(MESSAGE_TIME, &anyone(), length, offset, part).unwrap();
    }
    assert!(core.areas.message_in.iter().all(|byte| *byte == 0));
}

#[test]
fn a_core_that_stops_or_is_wiped_keeps_nothing_of_a_long_message() {
    for wiped in [false, true] {
        let mut memories = memories(&one_suite_config(), DEVICES);
        let (mut nodes, groups) = far_behind(&mut memories);
        let message = long_host_line(&groups);
        let length = u64::try_from(message.len()).unwrap();
        let half = message.len() / 2;
        let core = &mut nodes[FIRST].core;
        core.receive(MESSAGE_TIME, &anyone(), length, 0, &message[..half]).unwrap();
        if wiped {
            core.wipe().unwrap();
        } else {
            core.stop(StopReason::OwnKeyCopied).unwrap();
        }
        assert!(core.areas.message_in.iter().chain(core.areas.next_group.iter()).all(|byte| *byte == 0));
        let rest = core.receive(MESSAGE_TIME, &anyone(), length, u64::try_from(half).unwrap(), &message[half..]);
        assert_eq!(rest, Err(if wiped { Status::WrongState } else { Status::Discarded }));
        if !wiped {
            assert_eq!(discarded_by(core), Rule::Stopped);
            assert_eq!(nodes[FIRST].event_kinds(), [EVENT_KIND_STOPPED]);
        }
    }
}

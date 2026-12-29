// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the boot counts a device remembers of the sessions it took in its own session: an
//! announcement of an earlier session of a device is not taken either once the session held of that
//! device has gone with its pipe (format 7.2, 7.5).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::log::KeyReference;
use super::names::Rule;
use super::peers::Answer;
use super::taken_sessions::TakenSessionSlot;
use super::unit_bootstrap_support as bootstrapping;
use super::unit_group_support::{Bytes, TestGroup};
use super::unit_new_state::{assert_second_forgotten, first_takes, on_earlier, second_beside_line};
use super::unit_pipes_support::*;
use super::unit_session_support::{START, confirm_records, poll_message};
use super::unit_state::{LATER, anyone, confirm_with, fields_of, host_line_message, numbered, state_config};
use super::unit_support::*;
use crate::codec::{
    Announcement, AnnouncementWithLine, Element, LineIndex, MessageKind, Number, OWN_MINOR_VERSION, ProvenLine, Reader,
    SessionAnnouncement,
};
use crate::status::Status;

/// A host and a new device.
const PAIR: usize = 2;
/// The lines of the two group members.
const FIRST_LINE: LineIndex = LineIndex::FIRST;
const SECOND_LINE: LineIndex = LineIndex::of(1);
/// The group state in which the two members are linked again.
const LINKED_AGAIN: Number = LATER.plus(1);
/// The boot count of the second session of a device.
const SECOND_SESSION: Number = Number::FIRST.plus(1);
/// The first byte of the key references that fill a table: no device of the tests has one of them.
const FILLER_REFERENCE_BYTE: u8 = 0xF1;

/// `announcement`, a session announcement, beside line `index` of `group`.
fn beside(group: &TestGroup, index: LineIndex, announcement: &[u8]) -> Vec<u8> {
    let line = group.proven_line(index);
    let message = AnnouncementWithLine {
        minor_version: OWN_MINOR_VERSION,
        group_state_epoch: group.epoch,
        group_state_number: group.group_state_number,
        line: ProvenLine::read(&mut Reader::new(&line), group.suite).unwrap(),
        announcement: Announcement::Session(session_in(announcement)),
        tail: &[],
    };
    let mut bytes = Bytes::default();
    message.write(group.suite, &mut bytes).unwrap();
    bytes.0
}

/// A session announcement of node `node` with `boot_count` and the session public key of node `key_of`.
fn announcement_of(nodes: &[Node<'_>], group: &TestGroup, node: usize, key_of: usize, boot_count: Number) -> Vec<u8> {
    let session_key = nodes[key_of].core.areas.session_public.to_vec();
    let device = nodes[node].device();
    let session = SessionAnnouncement {
        minor_version: OWN_MINOR_VERSION,
        epoch: group.epoch,
        device: device.as_bytes(),
        session_key: &session_key[..group.suite.lengths().session_key],
        boot_count,
        tail: &[],
        device_signature: &[],
    };
    signed_again(&nodes[node], group, &session)
}

/// Begins the second session of each of `nodes`, so that each has an earlier one, and lets them make their
/// pipes again.
fn begin_second_sessions(nodes: &mut [Node<'_>]) {
    for node in nodes.iter_mut() {
        node.core.start_session(START + 1).unwrap();
        confirm_records(&mut node.core);
    }
    // Packets of the pipes before arrive in the new sessions.
    assert!(settle(nodes).iter().all(|(_, rule)| *rule == Rule::Addressee));
    assert!(nodes.iter().all(|node| node.core.state().boot_count == Some(SECOND_SESSION)));
}

/// The group state [`LINKED_AGAIN`], which links the two members, on nodes of which the first held a
/// session of the second, made no answer to it, and forgot it with the group state before, which linked them
/// no more: it goes on with its session.
fn linked_again(memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup) {
    let mut nodes = on_earlier(memories);
    begin_second_sessions(&mut nodes);
    let slot = slot_of(&nodes[FIRST].core, &nodes[SECOND].device());
    nodes[FIRST].core.peer_table[slot].peer.as_mut().unwrap().pipe.answer = Answer::Cancelled;
    let mut later = group_of(&nodes, HOST_LINE);
    later.lines[FIRST].permissions = vec![HOST_LINE];
    later.lines[SECOND].permissions = vec![HOST_LINE];
    let later = numbered(later, LATER);
    first_takes(&mut nodes, &later, FIRST_LINE, fields_of(&later));
    let message = second_beside_line(&nodes, &later, SECOND_LINE);
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &message), Err(Status::Discarded));
    assert_second_forgotten(&mut nodes);
    let again = numbered(group_of(&nodes, HOST_LINE), LINKED_AGAIN);
    give(&mut nodes[FIRST].core, &anyone(), &host_line_message(&again, FIRST_LINE)).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(nodes[FIRST].core.state().group_state_number, Some(LINKED_AGAIN));
    // What the first sends of itself is not looked at here.
    while poll_message(&mut nodes[FIRST].core).is_some() {}
    (nodes, again)
}

/// Checks that node `to` discards `message` of node `from` for its session, holds none of that device,
/// and sends nothing back.
fn assert_earlier_refused(nodes: &mut [Node<'_>], to: usize, from: usize, message: &[u8]) {
    let device = nodes[from].device();
    assert_eq!(give_to(nodes, to, from, message), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[to].core), Rule::Session);
    assert_eq!(nodes[to].core.last_error().unwrap().device, device);
    assert_eq!(nodes[to].core.peer_slot(device.as_bytes()), None);
    assert!(nodes[to].core.clear_reply.is_none(), "there is no announcement held to send back");
}

/// The boot count of the session node `node` holds of node `other`.
fn held_boot_count(nodes: &[Node<'_>], node: usize, other: usize) -> Number {
    let slot = slot_of(&nodes[node].core, &nodes[other].device());
    nodes[node].core.peer_table[slot].peer.as_ref().unwrap().boot_count
}

#[test]
fn an_earlier_session_of_a_device_linked_again_is_not_taken() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, group) = linked_again(&mut memories);
    let taken = nodes[SECOND].core.state().boot_count;
    let earlier = announcement_of(&nodes, &group, SECOND, SECOND, taken.unwrap().minus(1));
    let earlier = beside(&group, SECOND_LINE, &earlier);
    assert_earlier_refused(&mut nodes, FIRST, SECOND, &earlier);
    assert!(poll_message(&mut nodes[FIRST].core).is_none());
    // The session taken before begins a new pipe, and after it a later one is remembered in its place.
    let same = beside(&group, SECOND_LINE, &announcement_of(&nodes, &group, SECOND, SECOND, taken.unwrap()));
    give_to(&mut nodes, FIRST, SECOND, &same).unwrap();
    assert_eq!(held_boot_count(&nodes, FIRST, SECOND), taken.unwrap());
    let next = taken.unwrap().plus(1);
    let later = beside(&group, SECOND_LINE, &announcement_of(&nodes, &group, SECOND, HOST, next));
    give_to(&mut nodes, FIRST, SECOND, &later).unwrap();
    let slot = slot_of(&nodes[FIRST].core, &nodes[SECOND].device());
    nodes[FIRST].core.forget_peer(slot);
    assert_earlier_refused(&mut nodes, FIRST, SECOND, &same);
}

#[test]
fn another_session_key_with_the_same_boot_count_is_no_evidence() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, group) = linked_again(&mut memories);
    let taken = nodes[SECOND].core.state().boot_count;
    let other_key = beside(&group, SECOND_LINE, &announcement_of(&nodes, &group, SECOND, HOST, taken.unwrap()));
    give_to(&mut nodes, FIRST, SECOND, &other_key).unwrap();
    assert_eq!(held_boot_count(&nodes, FIRST, SECOND), taken.unwrap());
    assert!(poll_record(&mut nodes[FIRST].core).is_none(), "no evidence is written");
}

#[test]
fn a_new_own_session_remembers_no_boot_count() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, group) = linked_again(&mut memories);
    let earlier = nodes[SECOND].core.state().boot_count.unwrap().minus(1);
    let message = beside(&group, SECOND_LINE, &announcement_of(&nodes, &group, SECOND, SECOND, earlier));
    assert_earlier_refused(&mut nodes, FIRST, SECOND, &message);
    nodes[FIRST].core.start_session(START + 1).unwrap();
    confirm_records(&mut nodes[FIRST].core);
    give_to(&mut nodes, FIRST, SECOND, &message).unwrap();
    assert_eq!(held_boot_count(&nodes, FIRST, SECOND), earlier);
}

/// Fills the free entries of the table of `core` with devices that are none of the test.
fn fill_taken_sessions(core: &mut super::Core<'_>) {
    for (position, slot) in core.taken_sessions.iter_mut().enumerate() {
        if slot.device == KeyReference::NONE {
            let device = KeyReference::new(&[FILLER_REFERENCE_BYTE, u8::try_from(position).unwrap()]).unwrap();
            *slot = TakenSessionSlot { device, boot_count: Some(Number::FIRST) };
        }
    }
}

#[test]
fn a_new_own_session_begins_without_room_to_remember_a_device() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = on_earlier(&mut memories);
    let group = numbered(group_of(&nodes, HOST_LINE), nodes[FIRST].core.state().group_state_number.unwrap());
    let boot_count = nodes[FIRST].core.state().boot_count;
    let message = beside(
        &group,
        SECOND_LINE,
        &announcement_of(&nodes, &group, SECOND, SECOND, nodes[SECOND].core.state().boot_count.unwrap()),
    );
    // A device that has an entry is taken with a full table.
    fill_taken_sessions(&mut nodes[FIRST].core);
    let slot = slot_of(&nodes[FIRST].core, &nodes[SECOND].device());
    nodes[FIRST].core.forget_peer(slot);
    give_to(&mut nodes, FIRST, SECOND, &message).unwrap();
    assert_eq!(nodes[FIRST].core.state().boot_count, boot_count);
    // One that has none is not, and no entry is given up for it: the own session ends.
    nodes[FIRST].core.forget_peer(slot);
    nodes[FIRST].core.forget_taken_sessions();
    fill_taken_sessions(&mut nodes[FIRST].core);
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &message), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Capacity);
    assert_eq!(nodes[FIRST].core.state().boot_count, boot_count.map(|number| number.plus(1)));
    assert!(nodes[FIRST].core.taken_sessions.iter().all(|slot| *slot == TakenSessionSlot::default()));
    confirm_records(&mut nodes[FIRST].core);
    give_to(&mut nodes, FIRST, SECOND, &message).unwrap();
    // The two make a pipe in the new session; its table of events may be full for a packet meanwhile.
    assert!(settle(&mut nodes).iter().all(|(node, rule)| (*node, *rule) == (FIRST, Rule::Capacity)));
    let second = nodes[SECOND].device();
    let slot = slot_of(&nodes[FIRST].core, &second);
    assert!(nodes[FIRST].core.peer_table[slot].peer.as_ref().unwrap().pipe.keys.is_some());
}

#[test]
fn a_host_takes_no_earlier_session_of_a_member_it_forgot() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, group) = hosted_nodes(&mut memories);
    assert!(settle(&mut nodes).is_empty());
    begin_second_sessions(&mut nodes);
    let taken = held_boot_count(&nodes, HOST, FIRST);
    let slot = slot_of(&nodes[HOST].core, &nodes[FIRST].device());
    nodes[HOST].core.forget_peer(slot);
    let earlier = announcement_of(&nodes, &group, FIRST, FIRST, taken.minus(1));
    for message in [beside(&group, FIRST_LINE, &earlier), earlier] {
        assert_earlier_refused(&mut nodes, HOST, FIRST, &message);
    }
    let same = beside(&group, FIRST_LINE, &announcement_of(&nodes, &group, FIRST, FIRST, taken));
    give_to(&mut nodes, HOST, FIRST, &same).unwrap();
    assert_eq!(held_boot_count(&nodes, HOST, FIRST), taken);
}

#[test]
fn a_new_device_and_its_host_take_no_earlier_session() {
    let mut memories = memories(&bootstrapping::bootstrap_config(), PAIR);
    let (mut nodes, group) = bootstrapping::host_and_new(&mut memories);
    bootstrapping::bootstrap(&mut nodes, bootstrapping::NEW);
    begin_second_sessions(&mut nodes);
    let ends = [(bootstrapping::HOST, bootstrapping::NEW), (bootstrapping::NEW, bootstrapping::HOST)];
    for (to, from) in ends {
        let taken = held_boot_count(&nodes, to, from);
        let slot = slot_of(&nodes[to].core, &nodes[from].device());
        nodes[to].core.forget_peer(slot);
        let earlier = announcement_of(&nodes, &group, from, from, taken.minus(1));
        assert_earlier_refused(&mut nodes, to, from, &earlier);
        let same = announcement_of(&nodes, &group, from, from, taken);
        give_to(&mut nodes, to, from, &same).unwrap();
        assert_eq!(held_boot_count(&nodes, to, from), taken);
    }
}

#[test]
fn another_session_key_is_no_evidence_against_a_session_known_from_a_bootstrapping_only() {
    let mut memories = memories(&bootstrapping::bootstrap_config(), PAIR);
    let (mut nodes, group) = bootstrapping::host_and_new(&mut memories);
    let (code, _) = bootstrapping::issue(&mut nodes[bootstrapping::HOST], None);
    bootstrapping::start(&mut nodes[bootstrapping::NEW], &code);
    let (to, from) = (bootstrapping::HOST, bootstrapping::NEW);
    for kind in [MessageKind::NewDeviceAnnouncement, MessageKind::Packet] {
        let message = bootstrapping::message_of_bootstrapping(&mut nodes, from, kind);
        bootstrapping::deliver(&mut nodes, to, from, &message.bytes).unwrap();
    }
    assert!(!bootstrapping::store_all(&mut nodes[to]).is_empty());
    let taken = held_boot_count(&nodes, to, from);
    let slot = slot_of(&nodes[to].core, &nodes[from].device());
    let session_held = |nodes: &[Node<'_>]| {
        let held = nodes[to].core.peer_table[slot].peer.as_ref().unwrap();
        (held.session, held.announcement_length)
    };
    let before = session_held(&nodes);
    assert_eq!(before.1, 0, "it came in messages that others cannot check");
    let other_key = announcement_of(&nodes, &group, from, to, taken);
    assert_eq!(give_to(&mut nodes, to, from, &other_key), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[to].core), Rule::Session);
    assert_eq!(nodes[to].core.last_error().unwrap().device, nodes[from].device());
    assert!(poll_record(&mut nodes[to].core).is_none(), "no evidence is written");
    assert_eq!(session_held(&nodes), before);
    // The announcement of the session held is taken after it.
    let same = announcement_of(&nodes, &group, from, from, taken);
    give_to(&mut nodes, to, from, &same).unwrap();
    assert_eq!(session_held(&nodes), (before.0, same.len()));
}

/// Checks that a host holds the session of a new device once the exchange with it confirms it, and
/// remembers of it only what `prepare` made it remember.
fn assert_exchange_is_apart(prepare: impl Fn(&mut super::Core<'_>, KeyReference)) {
    let mut memories = memories(&bootstrapping::bootstrap_config(), PAIR);
    let (mut nodes, _) = bootstrapping::host_and_new(&mut memories);
    let (code, _) = bootstrapping::issue(&mut nodes[bootstrapping::HOST], None);
    bootstrapping::start(&mut nodes[bootstrapping::NEW], &code);
    let new = nodes[bootstrapping::NEW].device();
    prepare(&mut nodes[bootstrapping::HOST].core, new);
    let boot_count = nodes[bootstrapping::HOST].core.state().boot_count;
    let known = nodes[bootstrapping::HOST].core.taken_sessions.to_vec();
    for kind in [MessageKind::NewDeviceAnnouncement, MessageKind::Packet] {
        let message = bootstrapping::message_of_bootstrapping(&mut nodes, bootstrapping::NEW, kind);
        bootstrapping::deliver(&mut nodes, bootstrapping::HOST, bootstrapping::NEW, &message.bytes).unwrap();
    }
    // The admission request is written, and the host looks to exchange sessions with the device.
    assert!(!bootstrapping::store_all(&mut nodes[bootstrapping::HOST]).is_empty());
    let host = &nodes[bootstrapping::HOST].core;
    assert_eq!(host.state().boot_count, boot_count);
    assert!(host.peer_slot(new.as_bytes()).is_some());
    assert_eq!(*host.taken_sessions, *known);
}

#[test]
fn a_boot_count_of_a_bootstrapping_is_not_remembered_nor_compared() {
    assert_exchange_is_apart(|_, _| ());
    assert_exchange_is_apart(|host, new| assert!(host.remember_taken(new, Number::LAST)));
    assert_exchange_is_apart(|host, _| fill_taken_sessions(host));
}

#[test]
fn a_host_gives_no_answer_to_an_earlier_session_of_a_key_of_no_line() {
    let mut memories = memories(&host_config(), DEVICES + 1);
    let (group_memories, outsider) = memories.split_at_mut(DEVICES);
    let (mut nodes, group) = hosted_nodes(group_memories);
    assert!(settle(&mut nodes).is_empty());
    nodes.push(device_core(&mut outsider[0], host_config(), DEVICES));
    let removed = nodes[DEVICES].device();
    let taken = nodes[FIRST].core.state().boot_count;
    let next = taken.unwrap().plus(1);
    // The host took a session of the key while a line named it.
    assert!(nodes[HOST].core.remember_taken(removed, next));
    let earlier = announcement_of(&nodes, &group, DEVICES, FIRST, taken.unwrap());
    assert_earlier_refused(&mut nodes, HOST, DEVICES, &earlier);
    let host = &mut nodes[HOST].core;
    assert!(poll_message(host).is_none());
    let same = announcement_of(&nodes, &group, DEVICES, FIRST, next);
    give_to(&mut nodes, HOST, DEVICES, &same).unwrap();
    let answer = poll_message(&mut nodes[HOST].core).unwrap();
    assert_eq!(bootstrapping::kind_of(&answer.bytes), MessageKind::KeyNotInGroup);
}

/// The line of the host in a group state that names the first member and the host alone.
const HOST_LINE_OF_TWO: LineIndex = LineIndex::of(1);

#[test]
fn a_member_cannot_tell_that_a_group_state_names_a_device_no_more_and_goes_on_with_its_session() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = on_earlier(&mut memories);
    begin_second_sessions(&mut nodes);
    let first_message = second_beside_line(&nodes, &numbered(group_of(&nodes, HOST_LINE), LATER), SECOND_LINE);
    let members = [nodes[FIRST].public.clone(), nodes[HOST].public.clone()];
    let without_second = numbered(TestGroup::new(first_suite(), &members, HOST_LINE_OF_TWO), LATER);
    first_takes(&mut nodes, &without_second, FIRST_LINE, fields_of(&without_second));
    // Of the lines of a group state it holds its own and that of the host: no message tells it of the others.
    let second = nodes[SECOND].device();
    let slot = slot_of(&nodes[FIRST].core, &second);
    let again = numbered(group_of(&nodes, HOST_LINE), LINKED_AGAIN);
    give(&mut nodes[FIRST].core, &anyone(), &host_line_message(&again, FIRST_LINE)).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    while poll_message(&mut nodes[FIRST].core).is_some() {}
    assert_eq!(slot_of(&nodes[FIRST].core, &second), slot, "the session is held as before");
    // To an earlier session it sends the announcement it holds, as for any session held (format 7.3).
    let taken = held_boot_count(&nodes, FIRST, SECOND);
    let earlier = announcement_of(&nodes, &again, SECOND, HOST, taken.minus(1));
    let earlier = beside(&again, SECOND_LINE, &earlier);
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &earlier), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Session);
    let answer = poll_message(&mut nodes[FIRST].core).unwrap();
    assert!(first_message.ends_with(&answer.bytes), "the announcement of the second as it came");
    assert!(poll_message(&mut nodes[FIRST].core).is_none());
}

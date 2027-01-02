// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the pipes of a group member after it takes a new group state (format 6.7, 7.2,
//! 9.5, 9.13; goals 7, 8, 9): the host of the new group state is the one its host's line names,
//! every other device gets its place anew once its line in the new group state is taken, and
//! until then the pipe with it carries only line packets; a line that lets the two exchange
//! nothing ends the pipe and the session held; and the new group state starts with no
//! suspensions and no key revocations.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::events::{EVENT_KIND_GROUP_DISPLAY_NAMES, EVENT_KIND_GROUP_STATE_ACCEPTED, Event};
use super::names::{RecordKind, Rule};
use super::peers::{Peer, PeerLink, PeerPart, peer_part};
use super::transmit::TransportAddress;
use super::unit_group_support::Bytes;
use super::unit_group_support::TestGroup;
use super::unit_packets_support::{
    CertificateFields, LATER_MINOR_VERSION, certificate, certificate_packet, device_private, sealed_by,
};
use super::unit_pipes_support::*;
use super::unit_session_support::join;
use super::unit_state::{
    EARLIER, LATER, anyone, confirm_with, fields_of, host_joins, host_line_message, host_line_of_lines,
    number_and_ready, numbered, renamed, sealed_between, state_config, update_with,
};
use super::unit_support::*;
use crate::codec::{
    AnnouncementWithLine, AnyMessage, Element, FIRST_HOST_NUMBER, LineIndex, LinePacketContent, MAX_TAIL_LENGTH,
    Number, OWN_MINOR_VERSION, PacketContent, ProvenLine, Reader, SetupPacketContent,
};
use crate::status::Status;

/// The line of the first group member in the earlier group state.
const FIRST_LINE: LineIndex = LineIndex::FIRST;
/// The line of the second group member in the earlier group state.
const SECOND_LINE: LineIndex = LineIndex::of(1);
/// How often a test looks at an event that it took.
const TIMES_SHOWN: usize = 2;
/// The length of a transfer the tests open.
const TRANSFER_LENGTH: u32 = 16;
/// The application protocol of the transfers of the tests.
const PROTOCOL: u16 = 0x0D0E;
/// The transfer number of a setup packet the tests make.
const FIRST_TRANSFER: Number = Number::FIRST;
/// The threshold below which the first member forgets the host's transfers in the earlier group
/// state.
const FORGOTTEN_TRANSFERS: u32 = 5;

/// Two group members and the host on the group state [`EARLIER`], their pipes made and the
/// host's certificate taken by both.
pub(super) fn on_earlier(memories: &mut [Memory]) -> Vec<Node<'_>> {
    let mut nodes = nodes_in(memories, state_config());
    let earlier = numbered(group_of(&nodes, HOST_LINE), EARLIER);
    for member in [FIRST, SECOND] {
        join(&mut nodes[member].core, &earlier, LineIndex::at(member).unwrap());
    }
    host_joins(&mut nodes[HOST].core, &earlier);
    assert_eq!(settle(&mut nodes), []);
    for member in [FIRST, SECOND] {
        assert_eq!(number_and_ready(&nodes, member), (Some(EARLIER), true));
    }
    nodes
}

/// The first member takes `later`, in which it stands at line `own`, from an update of the host
/// with a certificate of `fields`, and writes its records.
pub(super) fn first_takes(nodes: &mut [Node<'_>], later: &TestGroup, own: LineIndex, fields: CertificateFields) {
    let host_private = device_private(&nodes[HOST].core);
    let update = update_with(&host_private, later, FIRST, |parts| {
        parts.number = EARLIER.get();
        parts.own = own.get();
        parts.own_name = own.get();
        parts.certificate = fields;
    });
    let packet = sealed_between(nodes, HOST, FIRST, &update);
    give_to(nodes, FIRST, HOST, &packet).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(nodes[FIRST].core.state().group_state_number, Some(LATER));
}

/// The announcement the first member holds of the session of the second, beside line `index` of
/// `later`.
pub(super) fn second_beside_line(nodes: &[Node<'_>], later: &TestGroup, index: LineIndex) -> Vec<u8> {
    let peer = peer_of(nodes, SECOND);
    let slot = slot_of(&nodes[FIRST].core, &peer.device);
    let length = peer.announcement_length;
    let area = &*nodes[FIRST].core.areas.peer_bytes;
    let held = peer_part(area, later.suite, slot, PeerPart::Announcement { length }).unwrap();
    let announcement = match AnyMessage::decode(held, later.suite).unwrap() {
        AnyMessage::SessionAnnouncement(session) => crate::codec::Announcement::Session(session),
        AnyMessage::AddressedSessionAnnouncement(addressed) => crate::codec::Announcement::Addressed(addressed),
        other => panic!("not an announcement: {other:?}"),
    };
    let line = later.proven_line(index);
    let message = AnnouncementWithLine {
        minor_version: OWN_MINOR_VERSION,
        group_state_epoch: later.epoch,
        group_state_number: LATER,
        line: ProvenLine::read(&mut Reader::new(&line), later.suite).unwrap(),
        announcement,
        tail: &[],
    };
    let mut bytes = Bytes::default();
    message.write(later.suite, &mut bytes).unwrap();
    bytes.0
}

/// What the first member holds of node `other`.
fn peer_of<'n>(nodes: &'n [Node<'_>], other: usize) -> &'n Peer {
    let device = nodes[other].device();
    let slot = slot_of(&nodes[FIRST].core, &device);
    nodes[FIRST].core.peer_table[slot].peer.as_ref().unwrap()
}

/// The line packet of line `index` of `group`, from node `from` to the first member.
fn line_packet(nodes: &mut [Node<'_>], group: &TestGroup, from: usize, index: LineIndex) -> Vec<u8> {
    let bytes = group.proven_line(index);
    let line = ProvenLine::read(&mut Reader::new(&bytes), group.suite).unwrap();
    let content = PacketContent::Line(LinePacketContent { group_state_number: group.group_state_number, line });
    let first = nodes[FIRST].device();
    sealed_by(&mut nodes[from].core, &first, &content)
}

/// A setup packet of the group state [`LATER`] from node `from` to the first member.
fn setup_packet(nodes: &mut [Node<'_>], from: usize) -> Vec<u8> {
    let content = PacketContent::Setup(SetupPacketContent {
        group_state_number: LATER,
        transfer_number: FIRST_TRANSFER,
        max_transfer_length: TRANSFER_LENGTH,
        application_protocol: PROTOCOL,
    });
    let first = nodes[FIRST].device();
    sealed_by(&mut nodes[from].core, &first, &content)
}

/// Checks that the first member holds the session of the host and nothing of the second member.
pub(super) fn assert_second_forgotten(nodes: &mut [Node<'_>]) {
    let second = nodes[SECOND].device();
    let core = &nodes[FIRST].core;
    assert_eq!(core.peer_slot(second.as_bytes()), None);
    assert_eq!(core.peer_count(), 1);
    assert_eq!(core.peer(0).unwrap().device, nodes[HOST].device());
    let opened = nodes[FIRST].core.open_transfer(MESSAGE_TIME, second.as_bytes(), TRANSFER_LENGTH, PROTOCOL);
    assert_eq!(opened, Err(Status::NoPeerSession));
}

#[test]
fn a_pipe_carries_only_line_packets_until_the_line_in_the_new_group_state_ends_or_places_it() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = on_earlier(&mut memories);
    // In the later group state the two members may send only to the host.
    let mut later = group_of(&nodes, HOST_LINE);
    later.lines[FIRST].permissions = vec![HOST_LINE];
    later.lines[SECOND].permissions = vec![HOST_LINE];
    let later = numbered(later, LATER);
    first_takes(&mut nodes, &later, FIRST_LINE, fields_of(&later));
    assert!(nodes[FIRST].core.state().ready);
    // The host is placed by its line held; the second member is not placed yet.
    let host_link = PeerLink { is_host: true, may_send_to: true, may_receive_from: true };
    assert_eq!(peer_of(&nodes, HOST).link, host_link);
    assert!(peer_of(&nodes, SECOND).place_unknown);
    assert_eq!(peer_of(&nodes, SECOND).link, PeerLink::default());
    let second = nodes[SECOND].device();
    let opened = nodes[FIRST].core.open_transfer(MESSAGE_TIME, second.as_bytes(), TRANSFER_LENGTH, PROTOCOL);
    assert_eq!(opened, Err(Status::NotReady));
    let host = nodes[HOST].device();
    nodes[FIRST].core.open_transfer(MESSAGE_TIME, host.as_bytes(), TRANSFER_LENGTH, PROTOCOL).unwrap();
    // Nothing but its line is taken from the second member.
    let setup = setup_packet(&mut nodes, SECOND);
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &setup), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::LineNotHeld);
    // Its line permits the two nothing: the pipe ends, and its session is held no longer.
    let line = line_packet(&mut nodes, &later, SECOND, SECOND_LINE);
    let slot = slot_of(&nodes[FIRST].core, &second);
    give_to(&mut nodes, FIRST, SECOND, &line).unwrap();
    assert_second_forgotten(&mut nodes);
    // Nothing of it stays in its place in the table, not even the address the line came from.
    assert_eq!(nodes[FIRST].core.latest_address(slot), TransportAddress::EMPTY);
}

#[test]
fn a_new_group_state_restarts_the_transfer_numbers_of_both_sides() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = on_earlier(&mut memories);
    let host = nodes[HOST].device();
    nodes[FIRST].take_events();
    let opened = nodes[FIRST].core.open_transfer(MESSAGE_TIME, host.as_bytes(), TRANSFER_LENGTH, PROTOCOL);
    assert_eq!(opened, Ok(FIRST_TRANSFER));
    nodes[FIRST].core.forget_transfers(host.as_bytes(), FORGOTTEN_TRANSFERS).unwrap();
    let later = numbered(group_of(&nodes, HOST_LINE), LATER);
    first_takes(&mut nodes, &later, FIRST_LINE, fields_of(&later));
    nodes[FIRST].take_events();
    // Its own numbers begin again, and the host's first transfer is taken.
    let opened = nodes[FIRST].core.open_transfer(MESSAGE_TIME, host.as_bytes(), TRANSFER_LENGTH, PROTOCOL);
    assert_eq!(opened, Ok(FIRST_TRANSFER));
    let setup = setup_packet(&mut nodes, HOST);
    give_to(&mut nodes, FIRST, HOST, &setup).unwrap();
}

/// More fields of a later minor version at the end of a group state than any version has.
const TOO_LONG_TAIL: &[u8] = &[0; MAX_TAIL_LENGTH + 1];

#[test]
fn a_group_state_offered_that_is_longer_than_the_device_holds_is_discarded_for_its_length() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = on_earlier(&mut memories);
    let mut later = numbered(group_of(&nodes, HOST_LINE), LATER);
    later.sign_with_tail(LATER_MINOR_VERSION, TOO_LONG_TAIL);
    let host_private = device_private(&nodes[HOST].core);
    let update = update_with(&host_private, &later, FIRST, |parts| parts.number = EARLIER.get());
    let packet = sealed_between(&mut nodes, HOST, FIRST, &update);
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), Err(Status::Discarded));
    assert_eq!(nodes[FIRST].core.last_error().unwrap().rule, Rule::Capacity);
    assert!(poll_record(&mut nodes[FIRST].core).is_none());
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(EARLIER), true));
}

#[test]
fn a_new_group_state_waits_for_room_for_its_acceptance_alone() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = on_earlier(&mut memories);
    nodes[FIRST].take_events();
    let later = numbered(group_of(&nodes, HOST_LINE), LATER);
    // The certificate that comes with it suspends the first member.
    let host_private = device_private(&nodes[HOST].core);
    let update = update_with(&host_private, &later, FIRST, |parts| {
        parts.number = EARLIER.get();
        parts.certificate = CertificateFields { suspended: vec![FIRST_LINE], ..fields_of(&later) };
    });
    let packet = sealed_between(&mut nodes, HOST, FIRST, &update);
    fill_events(&mut nodes[FIRST].core);
    give_to(&mut nodes, FIRST, HOST, &packet).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(EARLIER), true), "nothing changes without room");
    // With room for one event the group state is taken, and its certificate is in force once its number
    // is written.
    nodes[FIRST].core.poll_event().unwrap();
    nodes[FIRST].core.advance_and_log();
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), false));
    write_certificate_number(&mut nodes[FIRST].core);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true));
    nodes[FIRST].take_events();
    let events = &nodes[FIRST].events;
    let accepted = events.iter().position(|event| event.kind() == EVENT_KIND_GROUP_STATE_ACCEPTED).unwrap();
    let after = &events[accepted..];
    assert!(after.contains(&Event::Ready));
    assert!(after.contains(&Event::SuspensionChanged { device: nodes[FIRST].device(), suspended: true }));
}

#[test]
fn the_number_of_a_certificate_taken_while_a_new_group_state_is_written_is_not_written_after_it() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = on_earlier(&mut memories);
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    let later = numbered(group_of(&nodes, HOST_LINE), LATER);
    give(&mut nodes[FIRST].core, &anyone(), &host_line_message(&later, FIRST_LINE)).unwrap();
    // The host certifies the earlier group state again meanwhile.
    let earlier = numbered(group_of(&nodes, HOST_LINE), EARLIER);
    let fields = CertificateFields { host_number: NEXT_HOST_NUMBER, ..fields_of(&earlier) };
    let issued = certificate(&earlier, &fields, &device_private(&nodes[HOST].core));
    let first = nodes[FIRST].device();
    let packet = certificate_packet(&mut nodes[HOST].core, &first, &issued);
    give_to(&mut nodes, FIRST, HOST, &packet).unwrap();
    let written = confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), false));
    assert!(written.iter().all(|(kind, _)| *kind != RecordKind::CertificateNumber), "{written:?}");
}

/// What the certificate of the later group state of the tests of marks says of the second member.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mark {
    /// It suspends it.
    Suspended,
    /// It revokes its key.
    Revoked,
}

/// The first member on the later group state of the tests of marks, in which the two members
/// change places and whose certificate sets `mark` on the second member at the line the first
/// held before; and that group state.
fn places_changed(nodes: &mut [Node<'_>], mark: Mark) -> TestGroup {
    let mut later = group_of(nodes, HOST_LINE);
    later.lines.swap(usize::from(FIRST_LINE), usize::from(SECOND_LINE));
    let permissions = later.lines[usize::from(FIRST_LINE)].permissions.clone();
    later.lines[usize::from(FIRST_LINE)].permissions = later.lines[usize::from(SECOND_LINE)].permissions.clone();
    later.lines[usize::from(SECOND_LINE)].permissions = permissions;
    let later = numbered(later, LATER);
    let fields = match mark {
        // The first member is suspended too, at the line the second held before: what the
        // certificate says of that line is not the second member's.
        Mark::Suspended => CertificateFields { suspended: vec![FIRST_LINE, SECOND_LINE], ..fields_of(&later) },
        Mark::Revoked => CertificateFields { revoked: vec![FIRST_LINE], ..fields_of(&later) },
    };
    first_takes(nodes, &later, SECOND_LINE, fields);
    assert!(nodes[FIRST].core.state().ready);
    let marks = peer_of(nodes, SECOND).marks;
    assert!(!marks.suspended && !marks.key_revoked, "its place is not known yet");
    let marks = peer_of(nodes, HOST).marks;
    assert!(!marks.suspended && !marks.key_revoked);
    nodes[FIRST].take_events();
    nodes[FIRST].events.clear();
    later
}

/// Checks that the first member holds the second at its line of the later group state of
/// [`places_changed`], with `mark`, and reported so.
fn assert_placed_and_marked(nodes: &mut [Node<'_>], mark: Mark) {
    let peer = peer_of(nodes, SECOND);
    assert_eq!(peer.line_index, Some(FIRST_LINE));
    assert_eq!((peer.marks.suspended, peer.marks.key_revoked), (mark == Mark::Suspended, mark == Mark::Revoked));
    nodes[FIRST].take_events();
    let second = nodes[SECOND].device();
    let reported = match mark {
        Mark::Suspended => Event::SuspensionChanged { device: second, suspended: true },
        Mark::Revoked => Event::KeyRevocationChanged { device: second, revoked: true },
    };
    assert!(nodes[FIRST].events.contains(&reported), "{:?}", nodes[FIRST].events);
    if mark == Mark::Revoked {
        let opened = nodes[FIRST].core.open_transfer(MESSAGE_TIME, second.as_bytes(), TRANSFER_LENGTH, PROTOCOL);
        assert_eq!(opened, Err(Status::PeerKeyRevoked));
    }
}

#[test]
fn a_device_gets_the_marks_of_its_line_in_the_new_group_state_once_its_line_packet_is_taken() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = on_earlier(&mut memories);
    let later = places_changed(&mut nodes, Mark::Revoked);
    let line = line_packet(&mut nodes, &later, SECOND, FIRST_LINE);
    // Its place is all that is taken of the line of a device whose key the certificate revokes.
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &line), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::KeyRevoked);
    assert_placed_and_marked(&mut nodes, Mark::Revoked);
    assert!(!peer_of(&nodes, SECOND).line_held);
    let named = |event: &Event| matches!(event, Event::PeerDisplayName { .. });
    assert!(!nodes[FIRST].events.iter().any(named), "{:?}", nodes[FIRST].events);
}

#[test]
fn a_device_gets_its_place_in_the_new_group_state_also_from_an_announcement_of_its_session_held() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = on_earlier(&mut memories);
    // A certificate that revokes its key would refuse its announcement (format 6.7, 7.5).
    let later = places_changed(&mut nodes, Mark::Suspended);
    let message = second_beside_line(&nodes, &later, FIRST_LINE);
    give_to(&mut nodes, FIRST, SECOND, &message).unwrap();
    assert_placed_and_marked(&mut nodes, Mark::Suspended);
}

/// A host number after the first.
const NEXT_HOST_NUMBER: Number = FIRST_HOST_NUMBER.plus(1);

#[test]
fn a_new_group_state_starts_with_no_suspensions_and_no_key_revocations() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = on_earlier(&mut memories);
    // A later certificate of the earlier group state suspends both members and revokes the key
    // of the second.
    let earlier = numbered(group_of(&nodes, HOST_LINE), EARLIER);
    let fields = CertificateFields {
        host_number: NEXT_HOST_NUMBER,
        suspended: vec![FIRST_LINE, SECOND_LINE],
        revoked: vec![SECOND_LINE],
        ..fields_of(&earlier)
    };
    let issued = certificate(&earlier, &fields, &device_private(&nodes[HOST].core));
    let first = nodes[FIRST].device();
    let packet = certificate_packet(&mut nodes[HOST].core, &first, &issued);
    give_to(&mut nodes, FIRST, HOST, &packet).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert!(nodes[FIRST].core.state().suspended);
    assert!(peer_of(&nodes, SECOND).marks.suspended && peer_of(&nodes, SECOND).marks.key_revoked);
    nodes[FIRST].take_events();
    nodes[FIRST].events.clear();
    // A HostLine brings the later group state without a certificate.
    let later = numbered(group_of(&nodes, HOST_LINE), LATER);
    let message = host_line_of_lines(&later, &later.proven_line(HOST_LINE), &later.proven_line(FIRST_LINE));
    give(&mut nodes[FIRST].core, &anyone(), &message).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), false));
    assert!(!nodes[FIRST].core.state().suspended);
    let marks = peer_of(&nodes, SECOND).marks;
    assert!(!marks.suspended && !marks.key_revoked);
    // The acceptance reports the change; the next certificate reports from no marks.
    nodes[FIRST].take_events();
    let kinds: Vec<u32> = nodes[FIRST].events.iter().map(Event::kind).collect();
    assert_eq!(kinds, [EVENT_KIND_GROUP_STATE_ACCEPTED, EVENT_KIND_GROUP_DISPLAY_NAMES]);
    // To the host the member sends as after its start.
    let host = nodes[HOST].device();
    nodes[FIRST].core.open_transfer(MESSAGE_TIME, host.as_bytes(), TRANSFER_LENGTH, PROTOCOL).unwrap();
}

#[test]
fn a_certificate_that_came_with_a_group_state_is_not_taken_in_a_later_own_session() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, _) = super::unit_state::members_behind(&mut memories);
    // The update with the later group state and its certificate comes; its records wait.
    super::unit_state::settle_apart(&mut nodes);
    // A new own session begins before they are written: the certificate is of the session before.
    nodes[FIRST].core.start_session(super::unit_session_support::START + 1).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), false));
}

#[test]
fn a_certificate_after_a_host_line_brings_the_line_packets_without_the_names_of_the_host() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = on_earlier(&mut memories);
    let later = numbered(renamed(group_of(&nodes, HOST_LINE)), LATER);
    for member in [FIRST, SECOND] {
        let index = LineIndex::at(member).unwrap();
        give(&mut nodes[member].core, &anyone(), &host_line_message(&later, index)).unwrap();
        confirm_with(&mut nodes[member].core, Status::Ok);
        assert_eq!(number_and_ready(&nodes, member), (Some(LATER), false));
    }
    // The host, which stays on the earlier group state here, gives them no names, and theirs have changed:
    // what they ask is lost.
    let between_members = |nodes: &mut [Node<'_>]| {
        let (mut sealed, mut rounds) = (Vec::new(), Rounds::default());
        loop {
            rounds.begin();
            let messages = collect(nodes);
            if messages.is_empty() {
                return sealed;
            }
            for message in messages {
                for to in [FIRST, SECOND] {
                    if reaches(nodes, &message, to) && message.from != HOST {
                        let given = give_to(nodes, to, message.from, &message.bytes);
                        assert_eq!(given, Ok(()), "{:?}", discarded_by(&nodes[to].core));
                        sealed.push((message.from, message.bytes.clone()));
                    }
                }
            }
        }
    };
    // Each announces its session beside its line; nothing else goes before the certificate.
    assert_eq!(between_members(&mut nodes).iter().map(|(from, _)| *from).collect::<Vec<_>>(), [FIRST, SECOND]);
    let host_private = device_private(&nodes[HOST].core);
    for member in [FIRST, SECOND] {
        let device = nodes[member].device();
        let issued = certificate(&later, &fields_of(&later), &host_private);
        let packet = certificate_packet(&mut nodes[HOST].core, &device, &issued);
        give_to(&mut nodes, member, HOST, &packet).unwrap();
        write_certificate_number(&mut nodes[member].core);
        assert_eq!(number_and_ready(&nodes, member), (Some(LATER), true));
        assert!(!nodes[member].core.group.unwrap().has_names());
    }
    between_members(&mut nodes);
    // Each holds the line of the other now: a transfer between them is taken.
    let device = nodes[SECOND].device();
    nodes[FIRST].core.open_transfer(MESSAGE_TIME, device.as_bytes(), TRANSFER_LENGTH, PROTOCOL).unwrap();
    nodes[SECOND].core.set_receive_limit(PROTOCOL, TRANSFER_LENGTH).unwrap();
    assert_eq!(between_members(&mut nodes).len(), 1);
    let sent = |nodes: &[Node<'_>]| peer_of(nodes, SECOND).lines_sent;
    let lines_sent = sent(&nodes);
    assert!(lines_sent > 0);
    // The names that come later begin the line packets of this group state no second time.
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    nodes[FIRST].take_events();
    let update = update_with(&host_private, &later, FIRST, |parts| parts.number = LATER.get());
    let packet = sealed_between(&mut nodes, HOST, FIRST, &update);
    let given = give_to(&mut nodes, FIRST, HOST, &packet);
    assert_eq!(given, Ok(()), "{:?}", discarded_by(&nodes[FIRST].core));
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert!(nodes[FIRST].core.group.unwrap().has_names());
    between_members(&mut nodes);
    assert_eq!(sent(&nodes), lines_sent);
}

#[test]
fn a_taken_event_is_shown_until_the_next_is_taken() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = on_earlier(&mut memories);
    nodes[FIRST].take_events();
    let later = numbered(group_of(&nodes, HOST_LINE), LATER);
    let message = host_line_of_lines(&later, &later.proven_line(HOST_LINE), &later.proven_line(FIRST_LINE));
    let core = &mut nodes[FIRST].core;
    give(core, &anyone(), &message).unwrap();
    confirm_with(core, Status::Ok);
    for expected in [Some(EVENT_KIND_GROUP_STATE_ACCEPTED), Some(EVENT_KIND_GROUP_DISPLAY_NAMES), None] {
        core.take_event().unwrap();
        for _ in 0..TIMES_SHOWN {
            assert_eq!(core.taken_event().map(|(event, _)| event.kind()), expected);
        }
    }
}

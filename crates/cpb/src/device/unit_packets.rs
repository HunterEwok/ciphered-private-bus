// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the packets a core opens, takes and seals (format 6.7, 9.2 to 9.6, 9.10 to
//! 9.13; `api.md` 5.3), with cores of real devices passing their messages to each other and the
//! test playing the host's part of issuing group state certificates.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::config::Limits;
use super::events::{
    EVENT_KIND_KEY_DROPPED, EVENT_KIND_KEY_REVOCATION_CHANGED, EVENT_KIND_PEER_DISPLAY_NAME, EVENT_KIND_READY,
    EVENT_KIND_SUSPENSION_CHANGED, Event,
};
use super::group::decode_certificate_number;
use super::names::{KeyLocation, RecordKind, Rule};
use super::store::{StoreContent, StoreQueue};
use super::transmit::Destination;
use super::unit_group_support::{TEST_GROUP_STATE_NUMBER, TestGroup};
use super::unit_packets_support::*;
use super::unit_pipes_support::*;
use super::unit_support::*;
use crate::codec::{
    DisplayName, LineIndex, LinePacketContent, LineSet, MAX_TAIL_LENGTH, NamedLine, Number, PacketContent, PacketKind,
    Reader, StateRequestPacketContent, UpdateUnavailablePacketContent,
};
use crate::crypto::suite_crypto;
use crate::limits::{FailedOpenCounter, SealCounter};
use crate::status::Status;

/// The first host number the tests issue.
const FIRST_HOST_NUMBER: Number = Number::FIRST;
/// The line of the first group member.
const FIRST_LINE: LineIndex = LineIndex::FIRST;
/// The line of the second group member.
const SECOND_LINE: LineIndex = LineIndex::of(1);
/// The byte that fills a packet no key of the receiver opens.
const FORGED_BYTE: u8 = 0xA5;
/// The bit flipped in a packet to break its tag.
const FLIPPED_BIT: u8 = 1;

/// Three devices whose pipes are made and whose messages have all passed.
fn settled(memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup) {
    let (mut nodes, group) = started_group(memories, test_config());
    let discards = settle(&mut nodes);
    assert!(discards.is_empty(), "{discards:?}");
    for node in &mut nodes {
        node.event_kinds();
    }
    (nodes, group)
}

/// The certificate of `fields`, signed by the host, in a packet from the host to node `to`.
fn from_host(nodes: &mut [Node<'_>], group: &TestGroup, fields: &CertificateFields, to: usize) -> Vec<u8> {
    let message = certificate(group, fields, &device_private(&nodes[HOST].core));
    let device = nodes[to].device();
    certificate_packet(&mut nodes[HOST].core, &device, &message)
}

/// Gives node `to` the certificate of `fields` from the host, and writes its number; the status.
fn certify(nodes: &mut [Node<'_>], group: &TestGroup, fields: &CertificateFields, to: usize) -> Result<(), Status> {
    certify_unwritten(nodes, group, fields, to)?;
    write_certificate_number(&mut nodes[to].core);
    Ok(())
}

/// Gives node `to` the certificate of `fields` from the host, its number not written yet; the status.
fn certify_unwritten(
    nodes: &mut [Node<'_>],
    group: &TestGroup,
    fields: &CertificateFields,
    to: usize,
) -> Result<(), Status> {
    let packet = from_host(nodes, group, fields, to);
    give_to(nodes, to, HOST, &packet)
}

/// The check that discarded the last message node `to` refused.
fn refused(nodes: &[Node<'_>], to: usize) -> Rule {
    discarded_by(&nodes[to].core)
}

/// The records waiting in `core`, polled and confirmed.
fn records(core: &mut Core<'_>) -> Vec<Polled> {
    core::iter::from_fn(|| {
        let polled = poll_record(core)?;
        core.confirm_store(polled.store_id, Status::Ok.value(), 0).unwrap();
        Some(polled)
    })
    .collect()
}

#[test]
fn the_event_of_a_display_name_lends_the_name_as_it_came_however_late_it_is_polled() {
    let config =
        config_with(Limits { max_queued_outputs: ROOMY_QUEUED_OUTPUTS, ..test_limits() }, KeyLocation::InLibrary);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, group) = started_group(&mut memories, config);
    nodes[HOST].take_events();
    assert!(settle_unpolled(&mut nodes).is_empty());
    // The host forgets its peers, as when it stops, before the application polls the events.
    nodes[HOST].core.forget_peers();
    let mut names = Vec::new();
    while let Some((event, _)) = nodes[HOST].core.poll_event().unwrap() {
        if let Event::PeerDisplayName { device, name } = event {
            names.push((device, nodes[HOST].core.event_bytes(name).to_vec()));
        }
    }
    let lines = [(FIRST, FIRST_LINE), (SECOND, SECOND_LINE)];
    let expected: Vec<_> = lines
        .iter()
        .map(|(member, line)| (nodes[*member].device(), group.lines[usize::from(*line)].name.clone()))
        .collect();
    assert_eq!(names, expected);
}

#[test]
fn group_members_send_their_lines_to_the_host_at_once_and_to_each_other_only_once_certified() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = started_group(&mut memories, test_config());
    assert!(settle(&mut nodes).is_empty());
    // The host holds both lines and names; a member holds no other member's name yet.
    for (member, line) in [(FIRST, FIRST_LINE), (SECOND, SECOND_LINE)] {
        let device = nodes[member].device();
        assert_eq!(nodes[HOST].core.peer_display_name(&device), group.lines[usize::from(line)].name.as_slice());
    }
    let host_events: Vec<u32> = nodes[HOST].event_kinds();
    assert_eq!(host_events.iter().filter(|kind| **kind == EVENT_KIND_PEER_DISPLAY_NAME).count(), 2);
    let second = nodes[SECOND].device();
    assert!(nodes[FIRST].core.peer_display_name(&second).is_empty());
    assert!(!nodes[FIRST].core.state().ready);

    // A certificate makes each member ready; the two then exchange their lines.
    for member in [FIRST, SECOND] {
        nodes[member].event_kinds();
        certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER), member).unwrap();
        assert!(nodes[member].event_kinds().contains(&EVENT_KIND_READY));
        let state = nodes[member].core.state();
        assert!(state.ready && !state.suspended);
        assert_eq!(state.host_number, Some(FIRST_HOST_NUMBER));
        let discards = settle(&mut nodes);
        assert!(discards.is_empty(), "{discards:?}");
    }
    let first = nodes[FIRST].device();
    assert_eq!(nodes[SECOND].core.peer_display_name(&first), group.lines[usize::from(FIRST_LINE)].name.as_slice());
    assert_eq!(nodes[FIRST].core.peer_display_name(&second), group.lines[usize::from(SECOND_LINE)].name.as_slice());
    // The first member sent its line before the second could take it, so it sent it once more:
    // two line packets of one group state in one pipe, at most.
    let slot = slot_of(&nodes[FIRST].core, &second);
    assert_eq!(nodes[FIRST].core.peer_table[slot].peer.as_ref().unwrap().lines_sent, 2);
    let slot = slot_of(&nodes[SECOND].core, &first);
    assert_eq!(nodes[SECOND].core.peer_table[slot].peer.as_ref().unwrap().lines_sent, 1);
}

#[test]
fn a_certificate_taken_is_kept_as_its_number_and_hash() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    records(&mut nodes[FIRST].core);
    certify_unwritten(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER), FIRST).unwrap();
    let written = records(&mut nodes[FIRST].core);
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].kind, RecordKind::CertificateNumber);
    assert!(!written[0].secret);
    let (_, number) = decode_certificate_number(&written[0].bytes, nodes[FIRST].core.config()).unwrap();
    assert_eq!(number.host_number, FIRST_HOST_NUMBER);
    let held = nodes[FIRST].core.group.unwrap();
    let hash = first_suite().lengths().hash;
    assert_eq!(number.group_state_hash, &held.group_state_hash[..hash]);
    assert_eq!(number.certificate_hash, &held.certificate.unwrap().hash[..hash]);
}

#[test]
fn a_certificate_is_taken_only_as_format_6_7_says() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    let fields = CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(1));
    // Signed by another key than the host's.
    let other = device_private(&nodes[SECOND].core);
    let message = certificate(&group, &fields, &other);
    let first = nodes[FIRST].device();
    let packet = certificate_packet(&mut nodes[HOST].core, &first, &message);
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), Err(Status::Discarded));
    assert_eq!(refused(&nodes, FIRST), Rule::Signature);
    // Another host index.
    let mut wrong_host = fields.clone();
    wrong_host.host = FIRST_LINE;
    assert_eq!(certify(&mut nodes, &group, &wrong_host, FIRST), Err(Status::Discarded));
    assert_eq!(refused(&nodes, FIRST), Rule::Host);
    // An earlier group state.
    let mut earlier = fields.clone();
    earlier.group_state_number = TEST_GROUP_STATE_NUMBER.minus(1);
    assert_eq!(certify(&mut nodes, &group, &earlier, FIRST), Err(Status::Discarded));
    assert_eq!(refused(&nodes, FIRST), Rule::GroupStateNumber);
    assert!(!nodes[FIRST].core.state_request_owed);
    // A certificate without a number.
    let private = device_private(&nodes[HOST].core);
    let message =
        certificate(&group, &CertificateFields { host_number: MARKED_HOST_NUMBER, ..fields.clone() }, &private);
    let message = without_host_number(message);
    let first = nodes[FIRST].device();
    let packet = certificate_packet(&mut nodes[HOST].core, &first, &message);
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), Err(Status::Discarded));
    assert_eq!(refused(&nodes, FIRST), Rule::Malformed);
    assert!(!nodes[FIRST].core.state().ready);
    // Taken; the same again in this session, and an earlier number, are not.
    certify(&mut nodes, &group, &fields, FIRST).unwrap();
    assert_eq!(certify(&mut nodes, &group, &fields, FIRST), Err(Status::Discarded));
    assert_eq!(refused(&nodes, FIRST), Rule::GroupStateNumber);
    assert_eq!(
        certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER), FIRST),
        Err(Status::Discarded)
    );
    assert_eq!(refused(&nodes, FIRST), Rule::GroupStateNumber);
    assert_eq!(nodes[FIRST].core.state().host_number, Some(FIRST_HOST_NUMBER.plus(1)));
    // A later one is.
    certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(2)), FIRST).unwrap();
    assert_eq!(nodes[FIRST].core.state().host_number, Some(FIRST_HOST_NUMBER.plus(2)));
}

#[test]
fn a_certificate_of_a_later_group_state_is_asked_for_with_a_state_request() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    let mut later = CertificateFields::of(&group, FIRST_HOST_NUMBER);
    later.group_state_number = TEST_GROUP_STATE_NUMBER.plus(1);
    assert_eq!(certify(&mut nodes, &group, &later, FIRST), Err(Status::Discarded));
    assert_eq!(refused(&nodes, FIRST), Rule::GroupStateNumber);
    assert!(!nodes[FIRST].core.state().ready);
    // The member asks the host for the group state it holds.
    let passed = collect(&mut nodes);
    assert_eq!(passed.len(), 1);
    assert!(reaches(&nodes, &passed[0], HOST));
    assert!(!nodes[FIRST].core.state_request_owed);
}

#[test]
fn the_announcement_of_a_revoked_device_is_not_taken() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    let mut revoking = CertificateFields::of(&group, FIRST_HOST_NUMBER);
    revoking.revoked = vec![SECOND_LINE];
    certify(&mut nodes, &group, &revoking, FIRST).unwrap();
    assert!(settle(&mut nodes).is_empty());
    // A new session of the revoked device: its announcement with its line is not taken (format
    // 7.5, condition 4).
    nodes[SECOND].core.start_session(MESSAGE_TIME).unwrap();
    super::unit_session_support::confirm_records(&mut nodes[SECOND].core);
    assert!(settle(&mut nodes).contains(&(FIRST, Rule::KeyRevoked)));
}

#[test]
fn no_pipe_is_made_with_a_device_whose_key_is_revoked_while_the_pipe_is_being_made() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    let second = nodes[SECOND].device();
    certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER), FIRST).unwrap();
    assert!(settle(&mut nodes).is_empty());
    // The first member takes a new session of the second and makes its answer; before the answer is
    // sent, a certificate revokes the key of the second.
    nodes[SECOND].core.start_session(MESSAGE_TIME).unwrap();
    super::unit_session_support::confirm_records(&mut nodes[SECOND].core);
    for message in collect(&mut nodes) {
        if message.from == SECOND && reaches(&nodes, &message, FIRST) {
            give_to(&mut nodes, FIRST, SECOND, &message.bytes).unwrap();
        }
    }
    nodes[FIRST].take_events();
    nodes[FIRST].events.clear();
    let mut revoking = CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(1));
    revoking.revoked = vec![SECOND_LINE];
    certify(&mut nodes, &group, &revoking, FIRST).unwrap();
    // Nothing goes to the revoked device, and no session with it is reported as started (format 6.7).
    assert!(collect(&mut nodes).iter().all(|message| message.from != FIRST || !reaches(&nodes, message, SECOND)));
    nodes[FIRST].take_events();
    let events = core::mem::take(&mut nodes[FIRST].events);
    assert_eq!(events, [Event::KeyRevocationChanged { device: second, revoked: true }]);
    // Once a later certificate lifts the revocation, the answer goes and the pipe is made.
    certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(2)), FIRST).unwrap();
    assert!(collect(&mut nodes).iter().any(|message| message.from == FIRST && reaches(&nodes, message, SECOND)));
}

#[test]
fn a_pipe_that_waits_for_room_to_be_reported_is_not_made_while_the_key_of_its_device_is_revoked() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    let second = nodes[SECOND].device();
    certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER), FIRST).unwrap();
    assert!(settle(&mut nodes).is_empty());
    // The two exchange the announcements of a new session of the second. Before the last of them
    // comes, the first takes a certificate that revokes the key of the second, whose number is not
    // written yet, and has no room to report the pipe.
    nodes[SECOND].core.start_session(MESSAGE_TIME).unwrap();
    super::unit_session_support::confirm_records(&mut nodes[SECOND].core);
    let from_second: Vec<Passed> = collect(&mut nodes).into_iter().filter(|message| message.from == SECOND).collect();
    let to_all = |message: &&Passed| message.destination == Destination::AllDevices;
    let announcement = from_second.iter().find(to_all).unwrap();
    let answer = from_second.iter().find(|message| !to_all(message) && reaches(&nodes, message, FIRST)).unwrap();
    give_to(&mut nodes, FIRST, SECOND, &announcement.bytes).unwrap();
    assert!(collect(&mut nodes).iter().any(|message| message.from == FIRST && reaches(&nodes, message, SECOND)));
    let started = Event::PeerSessionStarted { device: second };
    let mut revoking = CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(1));
    revoking.revoked = vec![SECOND_LINE];
    certify_unwritten(&mut nodes, &group, &revoking, FIRST).unwrap();
    nodes[FIRST].take_events();
    nodes[FIRST].events.clear();
    fill_events(&mut nodes[FIRST].core);
    give_to(&mut nodes, FIRST, SECOND, &answer.bytes).unwrap();
    write_certificate_number(&mut nodes[FIRST].core);
    for _ in 0..ROUNDS_OF_EVENTS {
        nodes[FIRST].take_events();
    }
    let events = core::mem::take(&mut nodes[FIRST].events);
    assert!(events.contains(&Event::KeyRevocationChanged { device: second, revoked: true }));
    assert!(!events.contains(&started), "{events:?}");
    // Once a later certificate lifts the revocation, the pipe is made.
    certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(2)), FIRST).unwrap();
    for _ in 0..ROUNDS_OF_EVENTS {
        nodes[FIRST].take_events();
    }
    assert!(nodes[FIRST].events.contains(&started));
}

/// How many times a test takes the events of a core to let it report all that waits for room.
const ROUNDS_OF_EVENTS: usize = 3;

#[test]
fn the_announcement_held_of_a_revoked_device_goes_back_to_an_earlier_session() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = started_group(&mut memories, test_config());
    let first_round = announcements(&mut nodes);
    for message in &first_round {
        for to in 0..DEVICES {
            if reaches(&nodes, message, to) {
                give_to(&mut nodes, to, message.from, &message.bytes).unwrap();
            }
        }
    }
    assert!(settle(&mut nodes).is_empty());
    let boot_count = nodes[SECOND].core.state().boot_count;
    nodes[SECOND].core.start_session(MESSAGE_TIME).unwrap();
    super::unit_session_support::confirm_records(&mut nodes[SECOND].core);
    assert!(settle(&mut nodes).is_empty());
    let mut revoking = CertificateFields::of(&group, FIRST_HOST_NUMBER);
    revoking.revoked = vec![SECOND_LINE];
    certify(&mut nodes, &group, &revoking, FIRST).unwrap();
    settle(&mut nodes);
    // The member exchanges no packets with the revoked device, but sends back the announcement it
    // holds as it would to any device (format 6.7, 7.3).
    let earlier = from_node(&first_round, SECOND);
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &earlier), Err(Status::Discarded));
    assert_eq!(refused(&nodes, FIRST), Rule::Session);
    nodes[FIRST].take_events();
    super::unit_session_support::confirm_records(&mut nodes[FIRST].core);
    assert_sent_back(&mut nodes, FIRST, SECOND, boot_count.unwrap().plus(1));
}

#[test]
fn a_certificate_suspends_and_revokes_and_a_later_one_lifts_both() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    let first = nodes[FIRST].device();
    let second = nodes[SECOND].device();
    let mut marking = CertificateFields::of(&group, FIRST_HOST_NUMBER);
    marking.suspended = vec![FIRST_LINE];
    marking.revoked = vec![SECOND_LINE];
    certify(&mut nodes, &group, &marking, FIRST).unwrap();
    nodes[FIRST].take_events();
    let events = core::mem::take(&mut nodes[FIRST].events);
    assert!(events.contains(&Event::SuspensionChanged { device: first, suspended: true }));
    assert!(events.contains(&Event::KeyRevocationChanged { device: second, revoked: true }));
    assert!(events.contains(&Event::Ready));
    assert!(nodes[FIRST].core.state().suspended);
    let slot = slot_of(&nodes[FIRST].core, &second);
    assert!(nodes[FIRST].core.peer(u32::try_from(slot).unwrap()).unwrap().marks.key_revoked);
    // Nothing is sent to the revoked device, and nothing taken from it.
    assert!(collect(&mut nodes).iter().all(|message| !reaches(&nodes, message, SECOND)));
    let line = line_packet_of(&mut nodes, SECOND, FIRST);
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &line), Err(Status::Discarded));
    assert_eq!(refused(&nodes, FIRST), Rule::KeyRevoked);
    // A later certificate lifts both.
    certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(1)), FIRST).unwrap();
    nodes[FIRST].take_events();
    let events = core::mem::take(&mut nodes[FIRST].events);
    assert_eq!(
        events,
        vec![
            Event::SuspensionChanged { device: first, suspended: false },
            Event::KeyRevocationChanged { device: second, revoked: false },
        ]
    );
    let kinds: Vec<u32> = events.iter().map(|event| event.kind()).collect();
    assert_eq!(kinds, [EVENT_KIND_SUSPENSION_CHANGED, EVENT_KIND_KEY_REVOCATION_CHANGED]);
    assert!(!nodes[FIRST].core.state().suspended);
}

/// A line packet of node `from` to node `to`, sealed under their pipe.
fn line_packet_of(nodes: &mut [Node<'_>], from: usize, to: usize) -> Vec<u8> {
    let records = nodes[from].core.group_records.own_line.unwrap();
    let own_line = nodes[from].core.areas.own_line[..records].to_vec();
    let record = super::group::decode_own_line(&own_line, nodes[from].core.config()).unwrap();
    let (line, name) = (record.line, record.name.unwrap());
    let content = PacketContent::Line(LinePacketContent {
        group_state_number: TEST_GROUP_STATE_NUMBER,
        named_line: NamedLine { line: line.line, name },
    });
    let device = nodes[to].device();
    sealed_by(&mut nodes[from].core, &device, &content)
}

#[test]
fn a_packet_without_a_number_of_its_own_is_taken_once() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, _) = settled(&mut memories);
    let line = line_packet_of(&mut nodes, FIRST, HOST);
    give_to(&mut nodes, HOST, FIRST, &line).unwrap();
    assert_eq!(give_to(&mut nodes, HOST, FIRST, &line), Err(Status::Discarded));
    assert_eq!(refused(&nodes, HOST), Rule::Once);
    // A later one of the kind is taken.
    let again = line_packet_of(&mut nodes, FIRST, HOST);
    give_to(&mut nodes, HOST, FIRST, &again).unwrap();
}

#[test]
fn a_packet_whose_kind_does_not_belong_to_its_key_is_discarded() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, _) = settled(&mut memories);
    // A member sends no certificate packet or update unavailable packet; the host no state
    // request.
    let host = nodes[HOST].device();
    let first = nodes[FIRST].device();
    let unavailable = PacketContent::UpdateUnavailable(UpdateUnavailablePacketContent);
    let packet = sealed_by(&mut nodes[FIRST].core, &host, &unavailable);
    assert_eq!(give_to(&mut nodes, HOST, FIRST, &packet), Err(Status::Discarded));
    assert_eq!(refused(&nodes, HOST), Rule::PacketKindForKey);
    let request =
        PacketContent::StateRequest(StateRequestPacketContent { group_state_number: TEST_GROUP_STATE_NUMBER });
    let packet = sealed_by(&mut nodes[HOST].core, &first, &request);
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), Err(Status::Discarded));
    assert_eq!(refused(&nodes, FIRST), Rule::PacketKindForKey);
    assert_eq!(PacketContent::UpdateUnavailable(UpdateUnavailablePacketContent).kind(), PacketKind::UpdateUnavailable);
}

#[test]
fn a_packet_no_key_opens_is_discarded_and_a_key_that_reaches_nfail_is_dropped() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, _) = settled(&mut memories);
    let suite = first_suite();
    // A pointer the receiver holds no key for.
    let line = line_packet_of(&mut nodes, FIRST, HOST);
    let mut forged = line.clone();
    forged[crate::codec::MESSAGE_HEADER_LENGTH..crate::codec::PACKET_HEADER_LENGTH].fill(FORGED_BYTE);
    assert_eq!(give_to(&mut nodes, HOST, FIRST, &forged), Err(Status::Discarded));
    assert_eq!(refused(&nodes, HOST), Rule::PacketKey);
    // A broken tag counts; the count one short of Nfail reaches it and the key is dropped.
    let first = nodes[FIRST].device();
    let slot = slot_of(&nodes[HOST].core, &first);
    let limit = suite.lengths().failure_limit;
    let mut broken = line.clone();
    let last = broken.len() - 1;
    broken[last] ^= FLIPPED_BIT;
    assert_eq!(give_to(&mut nodes, HOST, FIRST, &broken), Err(Status::Discarded));
    assert_eq!(refused(&nodes, HOST), Rule::PacketKey);
    let receive = |core: &mut Core<'_>| {
        core.peer_table[slot].peer.as_mut().unwrap().pipe.keys.as_mut().unwrap().receive.as_mut().map(|key| {
            key.failed = FailedOpenCounter::at(suite, limit - 1);
        })
    };
    assert!(receive(&mut nodes[HOST].core).is_some());
    nodes[HOST].event_kinds();
    assert_eq!(give_to(&mut nodes, HOST, FIRST, &broken), Err(Status::Discarded));
    assert_eq!(refused(&nodes, HOST), Rule::FailedAuthenticationLimit);
    assert_eq!(nodes[HOST].core.last_error().unwrap().device, first);
    nodes[HOST].take_events();
    assert_eq!(nodes[HOST].events, vec![Event::KeyDropped { device: first }]);
    assert_eq!(Event::KeyDropped { device: first }.kind(), EVENT_KIND_KEY_DROPPED);
    // The key is gone: even the packet that was good opens no more.
    assert!(receive(&mut nodes[HOST].core).is_none());
    assert_eq!(give_to(&mut nodes, HOST, FIRST, &line), Err(Status::Discarded));
    assert_eq!(refused(&nodes, HOST), Rule::PacketKey);
}

/// The receiving keys of the pipe of slot `slot`.
fn receiving_keys<'a>(core: &'a mut Core<'_>, slot: usize) -> &'a mut crate::crypto::schedule::PacketKeys {
    let keys = core.peer_table[slot].peer.as_mut().unwrap().pipe.keys.as_mut().unwrap();
    &mut keys.receive.as_mut().unwrap().keys
}

/// The count of failed packets of the receiving key of slot `slot`.
fn failed_under(core: &Core<'_>, slot: usize) -> u64 {
    let keys = core.peer_table[slot].peer.as_ref().unwrap().pipe.keys.as_ref().unwrap();
    keys.receive.as_ref().unwrap().failed.failed()
}

#[test]
fn a_pointer_two_keys_share_is_tried_under_each_and_a_pointer_of_no_key_counts_against_none() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, _) = settled(&mut memories);
    // The member whose pipe at the host comes later in the table sends; the earlier key is tried
    // first.
    let mut members = [FIRST, SECOND].map(|node| (slot_of(&nodes[HOST].core, &nodes[node].device()), node));
    members.sort_unstable();
    let [(earlier, _), (later, sender)] = members;
    let line = line_packet_of(&mut nodes, sender, HOST);
    // A pointer of no key counts against no key.
    let mut forged = line.clone();
    forged[crate::codec::MESSAGE_HEADER_LENGTH..crate::codec::PACKET_HEADER_LENGTH].fill(FORGED_BYTE);
    assert_eq!(give_to(&mut nodes, HOST, sender, &forged), Err(Status::Discarded));
    assert_eq!(refused(&nodes, HOST), Rule::PacketKey);
    assert_eq!([failed_under(&nodes[HOST].core, earlier), failed_under(&nodes[HOST].core, later)], [0, 0]);
    // The earlier key takes the pointer of the later one: the packet fails under the first key it
    // is tried under, opens under the other, and counts against neither.
    let pointer = *receiving_keys(&mut nodes[HOST].core, later).key_pointer();
    receiving_keys(&mut nodes[HOST].core, earlier).set_key_pointer_for_tests(pointer);
    let mut broken = line.clone();
    let last = broken.len() - 1;
    broken[last] ^= FLIPPED_BIT;
    assert_eq!(give_to(&mut nodes, HOST, sender, &line), Ok(()));
    assert_eq!([failed_under(&nodes[HOST].core, earlier), failed_under(&nodes[HOST].core, later)], [0, 0]);
    // A packet that opens under neither counts against each.
    assert_eq!(give_to(&mut nodes, HOST, sender, &broken), Err(Status::Discarded));
    assert_eq!(refused(&nodes, HOST), Rule::PacketKey);
    let counted = failed_under(&nodes[HOST].core, later);
    assert!(counted > 0);
    assert_eq!(failed_under(&nodes[HOST].core, earlier), counted);
}

#[test]
fn a_key_that_may_seal_no_further_packet_begins_a_new_session() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    let second = nodes[SECOND].device();
    records(&mut nodes[FIRST].core);
    let slot = slot_of(&nodes[FIRST].core, &second);
    let boot_count = nodes[FIRST].core.state().boot_count;
    nodes[FIRST].core.peer_table[slot].peer.as_mut().unwrap().pipe.keys.as_mut().unwrap().sealed =
        SealCounter::at(first_suite(), None, 0);
    // The certificate makes the line owed to the second member; the key refuses it.
    certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER), FIRST).unwrap();
    assert!(poll_message_of(&mut nodes[FIRST].core).is_none());
    let state = nodes[FIRST].core.state();
    assert_eq!(state.boot_count, boot_count.map(|number| number.plus(1)), "a new session began");
    assert!(!state.ready, "the certificate was taken in the session that ended");
    assert!(
        nodes[FIRST]
            .core
            .peer_table
            .iter()
            .all(|entry| entry.peer.as_ref().is_none_or(|peer| peer.pipe.keys.is_none()))
    );
    assert!(records(&mut nodes[FIRST].core).iter().any(|polled| polled.kind == RecordKind::BootCountAndSeed));
}

/// Lines beyond the group state that a set written for a larger group state may name.
const LINES_BEYOND: u16 = 8;
/// The byte of the `recovery_key_hash` of another group.
const OTHER_HASH_BYTE: u8 = 0x6E;
/// The byte of the tail of a certificate of a later minor version.
const TAIL_BYTE: u8 = 0x7A;
/// A display name no line of the tests hashes.
const OTHER_NAME: &[u8] = b"not the name of the line";

#[test]
fn a_certificate_of_another_group_or_of_a_wrong_form_is_discarded_and_the_longest_taken() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    let fields = CertificateFields::of(&group, FIRST_HOST_NUMBER);
    // Another group.
    let mut other_group = fields.clone();
    other_group.recovery_key_hash = vec![OTHER_HASH_BYTE; first_suite().lengths().hash];
    assert_eq!(certify(&mut nodes, &group, &other_group, FIRST), Err(Status::Discarded));
    assert_eq!(refused(&nodes, FIRST), Rule::Epoch);
    // A set that names a line beyond the group state.
    let mut beyond = fields.clone();
    beyond.set_lines = group.line_count() + LINES_BEYOND;
    beyond.suspended = vec![LineIndex::of(group.line_count())];
    assert_eq!(certify(&mut nodes, &group, &beyond, FIRST), Err(Status::Discarded));
    assert_eq!(refused(&nodes, FIRST), Rule::Malformed);
    assert!(!nodes[FIRST].core.state().ready);
    // One with the longest tail of a later minor version is taken; no version has a longer tail.
    let mut too_long = fields.clone();
    too_long.tail = vec![TAIL_BYTE; MAX_TAIL_LENGTH + 1];
    let packet = from_host(&mut nodes, &group, &too_long, FIRST);
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), Err(Status::Discarded));
    assert_eq!(refused(&nodes, FIRST), Rule::Capacity);
    let mut longest = fields.clone();
    longest.tail = vec![TAIL_BYTE; MAX_TAIL_LENGTH];
    let packet = from_host(&mut nodes, &group, &longest, FIRST);
    give_to(&mut nodes, FIRST, HOST, &packet).unwrap();
    write_certificate_number(&mut nodes[FIRST].core);
    assert!(nodes[FIRST].core.state().ready);
}

#[test]
fn in_a_new_session_only_the_certificate_already_taken_is_taken_again_with_its_number() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    let fields = CertificateFields::of(&group, FIRST_HOST_NUMBER);
    certify(&mut nodes, &group, &fields, FIRST).unwrap();
    nodes[FIRST].core.start_session(MESSAGE_TIME).unwrap();
    super::unit_session_support::confirm_records(&mut nodes[FIRST].core);
    let discards = settle(&mut nodes);
    assert!(discards.is_empty(), "{discards:?}");
    assert!(!nodes[FIRST].core.state().ready);
    nodes[FIRST].event_kinds();
    // Another certificate with the number held is not taken; the one taken before is.
    let mut other = fields.clone();
    other.suspended = vec![SECOND_LINE];
    assert_eq!(certify(&mut nodes, &group, &other, FIRST), Err(Status::Discarded));
    assert_eq!(refused(&nodes, FIRST), Rule::GroupStateNumber);
    certify(&mut nodes, &group, &fields, FIRST).unwrap();
    assert!(nodes[FIRST].event_kinds().contains(&EVENT_KIND_READY));
    assert_eq!(nodes[FIRST].core.state().host_number, Some(FIRST_HOST_NUMBER));
}

/// The certificate of `group` under `host_number` that suspends the first group member and revokes
/// the key of the second.
fn marking_both(group: &TestGroup, host_number: Number) -> CertificateFields {
    CertificateFields {
        suspended: vec![FIRST_LINE],
        revoked: vec![SECOND_LINE],
        ..CertificateFields::of(group, host_number)
    }
}

/// What the first group member shows of the certificate it holds: whether it is ready and suspended,
/// the host number, and whether it holds the key of the second for revoked.
fn shown(nodes: &[Node<'_>]) -> (bool, bool, Option<Number>, bool) {
    let state = nodes[FIRST].core.state();
    let slot = slot_of(&nodes[FIRST].core, &nodes[SECOND].device());
    let revoked = nodes[FIRST].core.peer_table[slot].peer.as_ref().unwrap().marks.key_revoked;
    (state.ready, state.suspended, state.host_number, revoked)
}

#[test]
fn a_certificate_changes_nothing_before_its_number_is_written() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    nodes[FIRST].event_kinds();
    let fields = CertificateFields::of(&group, FIRST_HOST_NUMBER);
    certify_unwritten(&mut nodes, &group, &fields, FIRST).unwrap();
    // Also while the record is being written: neither ready, nor anything reported.
    let record = poll_record(&mut nodes[FIRST].core).unwrap();
    assert_eq!(record.kind, RecordKind::CertificateNumber);
    assert_eq!(shown(&nodes), (false, false, None, false));
    assert!(nodes[FIRST].event_kinds().is_empty());
    // It is taken once in the session all the same.
    assert_eq!(certify_unwritten(&mut nodes, &group, &fields, FIRST), Err(Status::Discarded));
    assert_eq!(refused(&nodes, FIRST), Rule::GroupStateNumber);
    nodes[FIRST].core.confirm_store(record.store_id, Status::Ok.value(), 0).unwrap();
    assert_eq!(shown(&nodes), (true, false, Some(FIRST_HOST_NUMBER), false));
    assert_eq!(nodes[FIRST].event_kinds(), [EVENT_KIND_READY]);

    // A suspension and a key revocation wait the same way; the certificate before stays in force.
    certify_unwritten(&mut nodes, &group, &marking_both(&group, FIRST_HOST_NUMBER.plus(1)), FIRST).unwrap();
    assert_eq!(shown(&nodes), (true, false, Some(FIRST_HOST_NUMBER), false));
    assert!(nodes[FIRST].event_kinds().is_empty());
    write_certificate_number(&mut nodes[FIRST].core);
    assert_eq!(shown(&nodes), (true, true, Some(FIRST_HOST_NUMBER.plus(1)), true));
    let device = nodes[FIRST].device();
    nodes[FIRST].take_events();
    assert!(nodes[FIRST].events.contains(&Event::SuspensionChanged { device, suspended: true }));
}

#[test]
fn a_certificate_whose_number_is_not_written_is_taken_when_it_comes_again() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER), FIRST).unwrap();
    nodes[FIRST].event_kinds();
    let marking = marking_both(&group, FIRST_HOST_NUMBER.plus(1));
    certify_unwritten(&mut nodes, &group, &marking, FIRST).unwrap();
    let record = poll_record(&mut nodes[FIRST].core).unwrap();
    nodes[FIRST].core.confirm_store(record.store_id, Status::StorageFailed.value(), 0).unwrap();
    assert_eq!(shown(&nodes), (true, false, Some(FIRST_HOST_NUMBER), false));
    assert!(nodes[FIRST].event_kinds().is_empty());
    certify(&mut nodes, &group, &marking, FIRST).unwrap();
    assert_eq!(shown(&nodes), (true, true, Some(FIRST_HOST_NUMBER.plus(1)), true));
}

#[test]
fn a_certificate_whose_number_is_written_in_the_next_session_brings_readiness_once_given_again() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    let fields = marking_both(&group, FIRST_HOST_NUMBER);
    certify_unwritten(&mut nodes, &group, &fields, FIRST).unwrap();
    let number = poll_record(&mut nodes[FIRST].core).unwrap();
    nodes[FIRST].core.start_session(MESSAGE_TIME).unwrap();
    super::unit_session_support::confirm_records(&mut nodes[FIRST].core);
    nodes[FIRST].core.confirm_store(number.store_id, Status::Ok.value(), 0).unwrap();
    nodes[FIRST].event_kinds();
    let state = nodes[FIRST].core.state();
    assert_eq!((state.ready, state.suspended, state.host_number), (false, true, Some(FIRST_HOST_NUMBER)));
    // So is the revocation: nothing is taken from the second group member.
    assert_eq!(settle(&mut nodes), [(FIRST, Rule::KeyRevoked)]);
    // Its number is written already: nothing more is asked to be written.
    certify_unwritten(&mut nodes, &group, &fields, FIRST).unwrap();
    assert!(poll_record(&mut nodes[FIRST].core).is_none());
    assert_eq!(shown(&nodes), (true, true, Some(FIRST_HOST_NUMBER), true));
    assert!(nodes[FIRST].event_kinds().contains(&EVENT_KIND_READY));
}

#[test]
fn the_number_of_an_earlier_certificate_written_puts_that_one_in_force() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    certify_unwritten(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER), FIRST).unwrap();
    let earlier = poll_record(&mut nodes[FIRST].core).unwrap();
    certify_unwritten(&mut nodes, &group, &marking_both(&group, FIRST_HOST_NUMBER.plus(1)), FIRST).unwrap();
    nodes[FIRST].core.confirm_store(earlier.store_id, Status::Ok.value(), 0).unwrap();
    assert_eq!(shown(&nodes), (true, false, Some(FIRST_HOST_NUMBER), false));
    let later = store_next(&mut nodes[FIRST].core);
    let (_, number) = decode_certificate_number(&later.bytes, nodes[FIRST].core.config()).unwrap();
    assert_eq!(number.host_number, FIRST_HOST_NUMBER.plus(1));
    assert_eq!(shown(&nodes), (true, true, Some(FIRST_HOST_NUMBER.plus(1)), true));
    nodes[FIRST].event_kinds();
    // Of two that wait and are not lent, only the number of the later one is written.
    for offset in 2..=3 {
        let fields = CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(offset));
        certify_unwritten(&mut nodes, &group, &fields, FIRST).unwrap();
    }
    assert_eq!(records(&mut nodes[FIRST].core).len(), 1);
    assert_eq!(shown(&nodes), (true, false, Some(FIRST_HOST_NUMBER.plus(3)), false));
}

#[test]
fn a_certificate_whose_number_is_written_is_in_force_before_its_events_have_room() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    nodes[FIRST].take_events();
    nodes[FIRST].events.clear();
    certify_unwritten(&mut nodes, &group, &marking_both(&group, FIRST_HOST_NUMBER), FIRST).unwrap();
    fill_events(&mut nodes[FIRST].core);
    write_certificate_number(&mut nodes[FIRST].core);
    assert_eq!(shown(&nodes), (true, true, Some(FIRST_HOST_NUMBER), true));
    nodes[FIRST].take_events();
    let (own, second) = (nodes[FIRST].device(), nodes[SECOND].device());
    let reported = |event: &Event| nodes[FIRST].events.iter().filter(|taken| *taken == event).count();
    assert_eq!(reported(&Event::SuspensionChanged { device: own, suspended: true }), 1);
    assert_eq!(reported(&Event::KeyRevocationChanged { device: second, revoked: true }), 1);
}

/// Fewer events than the certificate of [`marking_all`] reports to a device that was not ready: the own
/// suspension, the suspension and the key revocation of the second group member, and the readiness.
const FEWER_QUEUED_OUTPUTS: u32 = 3;

/// The first certificate of `group`, which suspends both group members and revokes the key of the
/// second.
fn marking_all(group: &TestGroup) -> CertificateFields {
    CertificateFields {
        suspended: vec![FIRST_LINE, SECOND_LINE],
        revoked: vec![SECOND_LINE],
        ..CertificateFields::of(group, FIRST_HOST_NUMBER)
    }
}

#[test]
fn a_certificate_that_reports_more_than_the_table_of_events_holds_is_in_force_whole() {
    let limits = Limits { max_queued_outputs: FEWER_QUEUED_OUTPUTS, ..test_limits() };
    let config = config_with(limits, KeyLocation::InLibrary);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, group) = started_group(&mut memories, config);
    assert_eq!(settle(&mut nodes), []);
    nodes[FIRST].event_kinds();
    records(&mut nodes[FIRST].core);
    // The table of events is empty, and never has room for all of them at once.
    certify(&mut nodes, &group, &marking_all(&group), FIRST).unwrap();
    assert_eq!(shown(&nodes), (true, true, Some(FIRST_HOST_NUMBER), true));
    // A later one that marks nobody, whose number is not written, changes nothing of that.
    let later = CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(1));
    certify_unwritten(&mut nodes, &group, &later, FIRST).unwrap();
    assert_eq!(number_with(&mut nodes, Status::StorageFailed), FIRST_HOST_NUMBER.plus(1));
    nodes[FIRST].take_events();
    assert_eq!(shown(&nodes), (true, true, Some(FIRST_HOST_NUMBER), true));
    let (own, second) = (nodes[FIRST].device(), nodes[SECOND].device());
    let reported = [
        Event::SuspensionChanged { device: own, suspended: true },
        Event::SuspensionChanged { device: second, suspended: true },
        Event::KeyRevocationChanged { device: second, revoked: true },
        Event::Ready,
    ];
    assert_eq!(nodes[FIRST].events, reported);
}

/// Fills the table of records of `core` with records of another kind than the number of a certificate.
fn fill_with_other_records(core: &mut Core<'_>) {
    while StoreQueue::has_room(core.store_table, 1) {
        core.store.queue(core.store_table, StoreContent::DeviceKey).unwrap();
    }
}

#[test]
fn a_certificate_is_taken_without_room_for_its_events_or_its_record() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    records(&mut nodes[FIRST].core);
    // The host sends it once in a session: the core drops it for no table that is full.
    fill_events(&mut nodes[FIRST].core);
    fill_with_other_records(&mut nodes[FIRST].core);
    certify_unwritten(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER), FIRST).unwrap();
    assert_eq!(shown(&nodes), (false, false, None, false));
    // Its number is written once the table of records has room.
    StoreQueue::unqueue(nodes[FIRST].core.store_table, |_| true);
    nodes[FIRST].core.advance_and_log();
    assert_eq!(number_with(&mut nodes, Status::Ok), FIRST_HOST_NUMBER);
    assert_eq!(shown(&nodes), (true, false, Some(FIRST_HOST_NUMBER), false));
    nodes[FIRST].events.clear();
    nodes[FIRST].take_events();
    assert_eq!(nodes[FIRST].events.last(), Some(&Event::Ready));
}

/// Polls the next record of the first group member, which is the number of a certificate, and confirms it
/// with `result`; the host number it holds.
fn number_with(nodes: &mut [Node<'_>], result: Status) -> Number {
    let core = &mut nodes[FIRST].core;
    let record = poll_record(core).unwrap();
    assert_eq!(record.kind, RecordKind::CertificateNumber);
    let host_number = decode_certificate_number(&record.bytes, core.config()).unwrap().1.host_number;
    core.confirm_store(record.store_id, result.value(), 0).unwrap();
    host_number
}

#[test]
fn of_the_certificates_that_come_while_a_number_is_written_the_latest_is_next() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    certify_unwritten(&mut nodes, &group, &marking_both(&group, FIRST_HOST_NUMBER), FIRST).unwrap();
    let written = poll_record(&mut nodes[FIRST].core).unwrap();
    let latest = FIRST_HOST_NUMBER.plus(2);
    for host_number in [FIRST_HOST_NUMBER.plus(1), latest] {
        certify_unwritten(&mut nodes, &group, &CertificateFields::of(&group, host_number), FIRST).unwrap();
    }
    nodes[FIRST].core.confirm_store(written.store_id, Status::Ok.value(), 0).unwrap();
    assert_eq!(shown(&nodes), (true, true, Some(FIRST_HOST_NUMBER), true));
    // Its number not written, the one before stays in force, and it is asked for again.
    assert_eq!(number_with(&mut nodes, Status::StorageFailed), latest);
    assert_eq!(shown(&nodes), (true, true, Some(FIRST_HOST_NUMBER), true));
    assert!(poll_record(&mut nodes[FIRST].core).is_none());
    nodes[FIRST].core.handle_timeout(MESSAGE_TIME).unwrap();
    assert_eq!(number_with(&mut nodes, Status::Ok), latest);
    assert_eq!(shown(&nodes), (true, false, Some(latest), false));
}

#[test]
fn a_later_certificate_comes_in_force_when_the_number_of_the_one_before_is_not_written() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    certify_unwritten(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER), FIRST).unwrap();
    let failed = poll_record(&mut nodes[FIRST].core).unwrap();
    let later = FIRST_HOST_NUMBER.plus(1);
    certify_unwritten(&mut nodes, &group, &marking_both(&group, later), FIRST).unwrap();
    nodes[FIRST].core.confirm_store(failed.store_id, Status::StorageFailed.value(), 0).unwrap();
    assert_eq!(shown(&nodes), (false, false, None, false));
    assert_eq!(number_with(&mut nodes, Status::Ok), later);
    assert_eq!(shown(&nodes), (true, true, Some(later), true));
}

#[test]
fn a_number_that_was_not_written_is_asked_for_again_in_a_new_session() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    let fields = marking_both(&group, FIRST_HOST_NUMBER);
    certify_unwritten(&mut nodes, &group, &fields, FIRST).unwrap();
    assert_eq!(number_with(&mut nodes, Status::StorageFailed), FIRST_HOST_NUMBER);
    nodes[FIRST].core.start_session(MESSAGE_TIME).unwrap();
    super::unit_session_support::confirm_records(&mut nodes[FIRST].core);
    // The suspension is in force; the readiness comes with the certificate given in the new session.
    let state = nodes[FIRST].core.state();
    assert_eq!((state.ready, state.suspended, state.host_number), (false, true, Some(FIRST_HOST_NUMBER)));
    // So is the revocation: nothing is taken from the second group member.
    assert_eq!(settle(&mut nodes), [(FIRST, Rule::KeyRevoked)]);
    certify(&mut nodes, &group, &fields, FIRST).unwrap();
    assert_eq!(shown(&nodes), (true, true, Some(FIRST_HOST_NUMBER), true));
}

#[test]
fn a_suspension_not_reported_yet_outlives_the_session() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    records(&mut nodes[FIRST].core);
    fill_events(&mut nodes[FIRST].core);
    certify(&mut nodes, &group, &marking_both(&group, FIRST_HOST_NUMBER), FIRST).unwrap();
    // The session ends before the application takes an event.
    nodes[FIRST].core.start_session(MESSAGE_TIME).unwrap();
    assert!(nodes[FIRST].core.state().suspended);
    nodes[FIRST].events.clear();
    nodes[FIRST].take_events();
    let suspended = Event::SuspensionChanged { device: nodes[FIRST].device(), suspended: true };
    assert_eq!(nodes[FIRST].events.iter().filter(|event| **event == suspended).count(), 1);
}

#[test]
fn a_suspension_not_reported_yet_outlives_the_session_of_the_device_suspended() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER), FIRST).unwrap();
    records(&mut nodes[FIRST].core);
    fill_events(&mut nodes[FIRST].core);
    let suspending =
        CertificateFields { suspended: vec![SECOND_LINE], ..CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(1)) };
    certify(&mut nodes, &group, &suspending, FIRST).unwrap();
    // The device suspended begins a new session, whose announcement finds the room of the event polled last.
    nodes[SECOND].core.start_session(MESSAGE_TIME).unwrap();
    super::unit_session_support::confirm_records(&mut nodes[SECOND].core);
    let announcement = poll_message_of(&mut nodes[SECOND].core).unwrap();
    nodes[FIRST].core.poll_event().unwrap().unwrap();
    give_to(&mut nodes, FIRST, SECOND, &announcement.bytes).unwrap();
    nodes[FIRST].events.clear();
    nodes[FIRST].take_events();
    let suspended = Event::SuspensionChanged { device: nodes[SECOND].device(), suspended: true };
    assert_eq!(nodes[FIRST].events.iter().filter(|event| **event == suspended).count(), 1);
}

#[test]
fn a_later_certificate_takes_the_place_of_the_number_that_waits_in_a_full_table() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    records(&mut nodes[FIRST].core);
    certify_unwritten(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER), FIRST).unwrap();
    fill_with_other_records(&mut nodes[FIRST].core);
    let later = FIRST_HOST_NUMBER.plus(1);
    certify_unwritten(&mut nodes, &group, &CertificateFields::of(&group, later), FIRST).unwrap();
    assert_eq!(nodes[FIRST].core.certificate.taken.unwrap().accepted.host_number, later);
}

#[test]
fn a_suspension_is_applied_with_room_for_just_its_event() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    records(&mut nodes[FIRST].core);
    certify(&mut nodes, &group, &CertificateFields::of(&group, FIRST_HOST_NUMBER), FIRST).unwrap();
    nodes[FIRST].take_events();
    let core = &mut nodes[FIRST].core;
    while core.events.room(core.event_table) > 1 {
        core.report(Event::Ready).unwrap();
    }
    let mut suspending = CertificateFields::of(&group, FIRST_HOST_NUMBER.plus(1));
    suspending.suspended = vec![SECOND_LINE];
    certify(&mut nodes, &group, &suspending, FIRST).unwrap();
    // Applied at once, before any event is polled.
    let slot = slot_of(&nodes[FIRST].core, &nodes[SECOND].device());
    let core = &nodes[FIRST].core;
    assert!(core.peer_table[slot].peer.as_ref().unwrap().marks.suspended);
    assert_eq!(core.events.room(core.event_table), 0);
}

#[test]
fn a_packet_waits_for_room_in_the_table_of_events_only_when_its_key_may_be_dropped() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, _) = settled(&mut memories);
    let line = line_packet_of(&mut nodes, FIRST, HOST);
    let host = &mut nodes[HOST].core;
    while host.events.has_room(host.event_table) {
        host.report(Event::Ready).unwrap();
    }
    // The packet reports nothing, and a failure would leave its key.
    give_to(&mut nodes, HOST, FIRST, &line).unwrap();
    // One failure more drops the key, which is reported.
    let suite = nodes[HOST].core.group.unwrap().suite;
    let slot = slot_of(&nodes[HOST].core, &nodes[FIRST].device());
    let failed = suite.lengths().failure_limit - 1;
    let keys = nodes[HOST].core.peer_table[slot].peer.as_mut().unwrap().pipe.keys.as_mut().unwrap();
    keys.receive.as_mut().unwrap().failed = FailedOpenCounter::at(suite, failed);
    let line = line_packet_of(&mut nodes, FIRST, HOST);
    assert_eq!(give_to(&mut nodes, HOST, FIRST, &line), Err(Status::Discarded));
    assert_eq!(refused(&nodes, HOST), Rule::Capacity);
    assert_eq!(failed_under(&nodes[HOST].core, slot), failed);
    // Once the application takes its events, the same packet is taken.
    nodes[HOST].take_events();
    give_to(&mut nodes, HOST, FIRST, &line).unwrap();
}

/// The own line record of node `from`.
fn own_line_of(nodes: &[Node<'_>], from: usize) -> Vec<u8> {
    let length = nodes[from].core.group_records.own_line.unwrap();
    nodes[from].core.areas.own_line[..length].to_vec()
}

#[test]
fn a_line_packet_is_taken_only_as_format_9_13_says() {
    let mut memories = memories(&test_config(), DEVICES);
    let (mut nodes, group) = settled(&mut memories);
    let config = *nodes[FIRST].core.config();
    let (first_record, second_record) = (own_line_of(&nodes, FIRST), own_line_of(&nodes, SECOND));
    let record = super::group::decode_own_line(&first_record, &config).unwrap();
    let (line, name) = (record.line, record.name.unwrap());
    let record = super::group::decode_own_line(&second_record, &config).unwrap();
    let (second_line, second_name) = (record.line, record.name.unwrap());
    let good = LinePacketContent {
        group_state_number: TEST_GROUP_STATE_NUMBER,
        named_line: NamedLine { line: line.line, name },
    };
    let host = nodes[HOST].device();
    let send = |nodes: &mut [Node<'_>], content: LinePacketContent<'_>| {
        let packet = sealed_by(&mut nodes[FIRST].core, &host, &PacketContent::Line(content));
        give_to(nodes, HOST, FIRST, &packet).err().map(|_| refused(nodes, HOST))
    };
    let mut later = good;
    later.group_state_number = later.group_state_number.plus(1);
    assert_eq!(send(&mut nodes, later), Some(Rule::GroupStateNumber));
    let beyond_bytes = line_set(&[LineIndex::of(group.line_count())], group.line_count() + LINES_BEYOND);
    let mut beyond = good;
    beyond.named_line.line.line.permissions = LineSet::read(&mut Reader::new(&beyond_bytes)).unwrap();
    assert_eq!(send(&mut nodes, beyond), Some(Rule::Malformed));
    let mut other_index = good;
    // Every other line of the group state is in the permissions of the first, so the packet
    // names a line beyond the group state.
    other_index.named_line.line.proof.line_index = LineIndex::of(group.line_count());
    assert_eq!(send(&mut nodes, other_index), Some(Rule::LineNotHeld));
    let other_line = LinePacketContent {
        group_state_number: TEST_GROUP_STATE_NUMBER,
        named_line: NamedLine { line: second_line.line, name: second_name },
    };
    assert_eq!(send(&mut nodes, other_line), Some(Rule::LineNotHeld));
    // The line of another device under the index of the sender: the host's line, which permits
    // nothing.
    let host_record = own_line_of(&nodes, HOST);
    let record = super::group::decode_own_line(&host_record, &config).unwrap();
    let (host_line, host_name) = (record.line, record.name.unwrap());
    let mut other_key = LinePacketContent {
        group_state_number: TEST_GROUP_STATE_NUMBER,
        named_line: NamedLine { line: host_line.line, name: host_name },
    };
    other_key.named_line.line.proof.line_index = FIRST_LINE;
    assert_eq!(send(&mut nodes, other_key), Some(Rule::LineNotHeld));
    let mut path = line.line.proof.path.to_vec();
    path[0] ^= FLIPPED_BIT;
    let mut broken_proof = good;
    broken_proof.named_line.line.proof.path = &path;
    assert_eq!(send(&mut nodes, broken_proof), Some(Rule::InclusionProof));
    let mut other_name = good;
    other_name.named_line.name.name = DisplayName(OTHER_NAME);
    assert_eq!(send(&mut nodes, other_name), Some(Rule::Malformed));
    assert_eq!(send(&mut nodes, good), None);
}

/// The next message `core` sends, if any.
fn poll_message_of(core: &mut Core<'_>) -> Option<super::unit_session_support::Sent> {
    super::unit_session_support::poll_message(core)
}

#[test]
fn every_registered_suite_has_a_shared_secret_the_core_holds() {
    for suite in crate::codec::REGISTERED_SUITES {
        assert!(suite.lengths().shared_secret <= super::peers::MAX_SHARED_SECRET_LENGTH, "{suite:?}");
    }
    assert!(suite_crypto(first_suite()).is_some());
}

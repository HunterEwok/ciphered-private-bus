// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of a host serving group members of earlier epochs (format 7.1, 7.4, 7.6, 9.7, 9.8, 13.3;
//! goal 10): it checks their sessions over the Group of their epoch and makes their pipes under it;
//! it brings them to its own epoch with the owner key updates it keeps, in a `HostLine` or a group
//! state update packet that is lent in parts and never held whole; and it tells a member of an
//! epoch from which it keeps them no more that it cannot.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::config::{Config, Limits};
use super::group::decode_own_line;
use super::kept::{longest_kept_update, message_part_length};
use super::log::KeyReference;
use super::names::{KeyLocation, RecordKind, Role, Rule, StopReason};
use super::peers::Peer;
use super::transmit::Destination;
use super::unit_chain::{epochs, links_of, write_records};
use super::unit_copied::{TEST_COPIED_KEYS, evidence_between, second_session, settle_first_round, with_line_of};
use super::unit_group_support::{TEST_EPOCH, TestGroup};
use super::unit_kept::{hosted_group_record, kept_records, load_records};
use super::unit_packets_support::sealed_by;
use super::unit_pipes_support::*;
use super::unit_removal::{REMOVING, assert_removed, without_first};
use super::unit_session_support::{SESSION_LOAD_PART, START, Sent, event_kinds, join, poll_message};
use super::unit_state::{
    EARLIER, LATER, anyone, confirm_with, host_joins, host_joins_pipes_apart, number_and_ready, numbered, state_limits,
};
use super::unit_support::*;
use crate::codec::{
    AnyMessage, HostLine, LinePacketContent, NamedLine, OwnerKeyUpdate, PacketContent, SessionAnnouncement,
    SetupPacketContent, StateRequestPacketContent,
};
use crate::status::Status;

/// The owner key updates between the members and the host.
const LINKS: usize = 3;
/// A part longer than any message of the tests but in the suites of long keys.
const LONG_PART: u32 = 4096;
/// The owner key updates a host of these tests keeps, and the Groups of earlier epochs.
pub(super) const KEPT: u32 = 4;
/// The length and application protocol of the transfers of the tests.
const TRANSFER_LENGTH: u32 = 64;
const PROTOCOL: u16 = 1;
/// The one update a host with one place keeps.
const ONE_UPDATE: u32 = 1;
/// The shortest part a core lends.
const ONE_BYTE: u32 = 1;
/// Bytes of an update unavailable packet (format 9.8).
pub(super) const UNAVAILABLE_LENGTH: usize = 36;
/// Bytes of an update that fits its place.
const ANY_LENGTH: usize = 1;
/// Bytes of a message without its updates, as the length of the area of parts is computed.
const WITHOUT_UPDATES: usize = 100;
/// Rounds of messages and records within which a member comes to the group state of its host.
const ROUNDS: usize = 4;

/// The configuration of a core that keeps every update and Group of the tests and lends messages in
/// parts of `part` bytes.
fn lending(part: u32) -> Config {
    let limits =
        Limits { kept_owner_key_updates: KEPT, max_hosted_epochs: KEPT, max_message_part: part, ..state_limits() };
    config_with(limits, KeyLocation::InLibrary)
}

/// Gives the host the records of the last of `groups` and of the updates from the group `from` of
/// them on, with the Groups of those before.
pub(super) fn load_kept(node: &mut Node<'_>, groups: &[TestGroup], from: usize) {
    load_records(&mut node.core, &kept_records(&groups[from..]));
    for group in &groups[..from] {
        let record = (RecordKind::HostedGroup, u32::from(group.epoch), hosted_group_record(group));
        load_records(&mut node.core, &[record]);
    }
}

/// Two members on the first of the groups of [`epochs`] and a host on the last, which keeps the
/// updates from the group `from` on; their pipes are made, and the host's certificate is owed.
fn members_epochs_behind(memories: &mut [Memory], config: Config, from: usize) -> (Vec<Node<'_>>, Vec<TestGroup>) {
    let mut nodes = nodes_in(memories, config);
    let groups = epochs(&nodes, LINKS);
    for member in [FIRST, SECOND] {
        join(&mut nodes[member].core, &groups[0], u16::try_from(member).unwrap());
    }
    load_kept(&mut nodes[HOST], &groups, from);
    if from == 0 {
        // The members discard the session announcement of an epoch they do not know (format 7.1).
        host_joins_pipes_apart(&mut nodes, &groups[LINKS], &[Rule::Epoch, Rule::GroupStateNumber]);
    } else {
        host_joins(&mut nodes[HOST].core, &groups[LINKS]);
    }
    (nodes, groups)
}

/// Every message `node` sends now.
pub(super) fn sent_by(node: &mut Node<'_>) -> Vec<Sent> {
    core::iter::from_fn(|| poll_message(&mut node.core)).collect()
}

/// The `HostLine` in `bytes`, if it is one.
fn host_line_in(bytes: &[u8]) -> Option<HostLine<'_>> {
    match AnyMessage::decode(bytes, first_suite()).unwrap() {
        AnyMessage::HostLine(host_line) => Some(host_line),
        _ => None,
    }
}

/// Checks that `host_line` carries the updates that lead through `groups`.
fn assert_leads_through(host_line: &HostLine<'_>, groups: &[TestGroup]) {
    let carried: Vec<OwnerKeyUpdate<'_>> = host_line.owner_key_updates.iter().map(Result::unwrap).collect();
    let updates = links_of(groups);
    assert_eq!(carried.len(), updates.len());
    for (link, update) in carried.iter().zip(&updates) {
        assert_eq!(AnyMessage::decode(update, first_suite()).unwrap(), AnyMessage::OwnerKeyUpdate(*link));
    }
    assert_eq!(host_line.group_state.group, groups.last().unwrap().group());
}

/// Passes messages and writes the records of the members until they are ready in the group of the
/// host.
fn members_come_to(nodes: &mut [Node<'_>], reached: &TestGroup) {
    for _ in 0..ROUNDS {
        settle(nodes);
        for member in [FIRST, SECOND] {
            confirm_with(&mut nodes[member].core, Status::Ok);
        }
    }
    assert_eq!(settle(nodes), []);
    for member in [FIRST, SECOND] {
        let state = nodes[member].core.state();
        assert_eq!((state.epoch, state.role), (reached.epoch, Role::Member));
        assert_eq!(number_and_ready(nodes, member), (reached.group_state_number, true));
        let (own, group_name) = nodes[member].core.held_names();
        assert!(!own.is_empty() && !group_name.is_empty());
    }
}

#[test]
fn the_host_brings_members_through_the_epochs_they_missed_in_an_update_packet_lent_in_parts() {
    for part in [ONE_BYTE, TEST_MESSAGE_PART, LONG_PART, u32::MAX] {
        let config = lending(part);
        let mut memories = memories(&config, DEVICES);
        let (mut nodes, groups) = members_epochs_behind(&mut memories, config, 0);
        let host = &nodes[HOST].core;
        for member in [FIRST, SECOND] {
            let slot = slot_of(host, &nodes[member].device());
            let peer = host.peer_table[slot].peer.as_ref().unwrap();
            assert!(peer.pipe.keys.is_some(), "a pipe under the Group of the member");
            assert_eq!(peer.epoch, TEST_EPOCH);
        }
        members_come_to(&mut nodes, &groups[LINKS]);
        assert!(nodes[HOST].core.transmit.is_none());
    }
}

#[test]
fn the_host_answers_a_line_of_an_earlier_epoch_with_a_host_line_of_the_updates_since() {
    let config = lending(TEST_MESSAGE_PART);
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, LINKS);
    load_kept(&mut nodes[HOST], &groups, 0);
    host_joins(&mut nodes[HOST].core, &groups[LINKS]);
    sent_by(&mut nodes[HOST]);
    for (member, behind) in [(FIRST, 0), (SECOND, 2)] {
        join(&mut nodes[member].core, &groups[behind], u16::try_from(member).unwrap());
        let announcement = poll_message(&mut nodes[member].core).unwrap().bytes;
        give_to(&mut nodes, HOST, member, &announcement).unwrap();
        let sent = sent_by(&mut nodes[HOST]);
        let host_line = host_line_in(&sent[0].bytes).expect("the HostLine goes before the answer");
        assert_leads_through(&host_line, &groups[behind..]);
        let AnyMessage::AddressedSessionAnnouncement(answer) =
            AnyMessage::decode(&sent[1].bytes, first_suite()).unwrap()
        else {
            panic!("not the answer")
        };
        assert_eq!(answer.epoch, groups[behind].epoch, "signed over the Group of the member");
        give_to(&mut nodes, member, HOST, &sent[0].bytes).unwrap();
        write_records(&mut nodes[member].core);
        assert_eq!(nodes[member].core.state().epoch, groups[LINKS].epoch);
    }
    members_come_to(&mut nodes, &groups[LINKS]);
}

#[test]
fn a_member_of_an_epoch_whose_updates_the_host_dropped_learns_it_and_stops() {
    let config = lending(TEST_MESSAGE_PART);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = members_epochs_behind(&mut memories, config, 1);
    let sent = sent_by(&mut nodes[FIRST]);
    give_to(&mut nodes, HOST, FIRST, &sent[0].bytes).unwrap();
    // No HostLine: the host has none of the updates of that epoch (format 7.4).
    let answers = sent_by(&mut nodes[HOST]);
    assert!(answers.iter().all(|sent| host_line_in(&sent.bytes).is_none()));
    let addressed = answers
        .iter()
        .find(|sent| {
            matches!(AnyMessage::decode(&sent.bytes, first_suite()), Ok(AnyMessage::AddressedSessionAnnouncement(_)))
        })
        .unwrap();
    give_to(&mut nodes, FIRST, HOST, &addressed.bytes).unwrap();
    let answer = sent_by(&mut nodes[FIRST]);
    give_to(&mut nodes, HOST, FIRST, &answer[0].bytes).unwrap();
    // The packet answers a state request that came before it too.
    let host = nodes[HOST].device();
    let request = PacketContent::StateRequest(StateRequestPacketContent { group_state_number: EARLIER });
    let request = sealed_by(&mut nodes[FIRST].core, &host, &request);
    give_to(&mut nodes, HOST, FIRST, &request).unwrap();
    let packets = sent_by(&mut nodes[HOST]);
    let [unavailable] = &packets[..] else { panic!("{} messages in place of the certificate", packets.len()) };
    assert_eq!(unavailable.bytes.len(), UNAVAILABLE_LENGTH);
    give_to(&mut nodes, FIRST, HOST, &unavailable.bytes).unwrap();
    write_records(&mut nodes[FIRST].core);
    let state = nodes[FIRST].core.state();
    assert_eq!((state.role, state.stop_reason), (Role::Stopped, StopReason::UpdateUnavailable));
}

#[test]
fn an_epoch_the_host_neither_was_the_host_in_nor_keeps_the_update_of_is_not_served() {
    let config = lending(TEST_MESSAGE_PART);
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, LINKS);
    join(&mut nodes[FIRST].core, &groups[0], 0);
    load_records(&mut nodes[HOST].core, &kept_records(&groups[1..]));
    host_joins(&mut nodes[HOST].core, &groups[LINKS]);
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    assert_eq!(give_to(&mut nodes, HOST, FIRST, &announcement), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[HOST].core), Rule::Epoch);
}

#[test]
fn a_removed_device_of_an_earlier_epoch_is_shown_its_removal_with_the_updates_since() {
    for from in [0, 1] {
        let config = lending(TEST_MESSAGE_PART);
        let mut memories = memories(&config, DEVICES);
        let mut nodes = nodes_in(&mut memories, config);
        let mut groups = epochs(&nodes, LINKS);
        let without = without_first(&nodes, REMOVING);
        let last = groups.last_mut().unwrap();
        last.lines = without.lines;
        last.host = without.host;
        last.group_state_number = REMOVING;
        last.sign();
        // A later number of an earlier epoch is an earlier group state (format 5).
        join(&mut nodes[FIRST].core, &numbered(groups[0].clone(), REMOVING + 1), 0);
        load_kept(&mut nodes[HOST], &groups, from);
        host_joins(&mut nodes[HOST].core, &groups[LINKS]);
        sent_by(&mut nodes[HOST]);
        let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
        give_to(&mut nodes, HOST, FIRST, &announcement).unwrap();
        let not_in_group = sent_by(&mut nodes[HOST]);
        give_to(&mut nodes, FIRST, HOST, &not_in_group[0].bytes).unwrap();
        let with_state = sent_by(&mut nodes[FIRST]);
        let shown = give_to(&mut nodes, HOST, FIRST, &with_state[0].bytes);
        if from > 0 {
            // It gets nothing from a host that keeps no update of its epoch (format 7.6).
            assert_eq!(shown, Err(Status::Discarded));
            assert_eq!(discarded_by(&nodes[HOST].core), Rule::Epoch);
            assert!(sent_by(&mut nodes[HOST]).is_empty());
            continue;
        }
        shown.unwrap();
        let absence = sent_by(&mut nodes[HOST]);
        assert_leads_through(&host_line_in(&absence[0].bytes).unwrap(), &groups);
        give_to(&mut nodes, FIRST, HOST, &absence[0].bytes).unwrap();
        assert_removed(&mut nodes[FIRST]);
    }
}

#[test]
fn a_removed_device_of_an_epoch_the_host_does_not_serve_gets_no_answer() {
    let config = lending(TEST_MESSAGE_PART);
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let first_epoch = epochs(&nodes, 0).remove(0);
    let next = without_first(&nodes, REMOVING).naming_next_owner().in_next_epoch(REMOVING);
    join(&mut nodes[FIRST].core, &first_epoch, 0);
    host_joins(&mut nodes[HOST].core, &next);
    sent_by(&mut nodes[HOST]);
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    assert_eq!(give_to(&mut nodes, HOST, FIRST, &announcement), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[HOST].core), Rule::Epoch);
    assert!(sent_by(&mut nodes[HOST]).is_empty());
}

#[test]
fn an_update_being_lent_keeps_its_place_and_a_new_session_drops_the_rest() {
    let config = config_with(
        Limits { kept_owner_key_updates: ONE_UPDATE, max_hosted_epochs: KEPT, ..state_limits() },
        KeyLocation::InLibrary,
    );
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, LINKS);
    join(&mut nodes[FIRST].core, &groups[0], 0);
    load_kept(&mut nodes[HOST], &groups[..=1], 0);
    host_joins(&mut nodes[HOST].core, &groups[1]);
    sent_by(&mut nodes[HOST]);
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    give_to(&mut nodes, HOST, FIRST, &announcement).unwrap();
    // One part of the HostLine is lent, and the next update takes a place beside the one it needs.
    let host = &mut nodes[HOST].core;
    let first = host.poll_transmit().unwrap().unwrap();
    assert!(first.message_length > u64::from(TEST_MESSAGE_PART));
    assert!(host.transmit.as_ref().unwrap().lends(u32::from(TEST_EPOCH)));
    assert!(host.has_place_for_update(groups[1].epoch, ANY_LENGTH));
    assert!(!host.has_place_for_update(groups[2].epoch, ANY_LENGTH), "the place of the update being lent");
    // The session ends with the move, and the rest of the message with it.
    give(host, &anyone(), &groups[1].owner_key_update(&groups[2])).unwrap();
    while !write_records(host).is_empty() {
        event_kinds(host);
    }
    assert_eq!(host.state().epoch, groups[2].epoch);
    assert!(host.transmit.is_none());
    assert!(host.has_place_for_update(groups[2].epoch, ANY_LENGTH));
}

#[test]
fn an_update_dropped_while_it_is_lent_keeps_its_place_until_the_message_is_lent_whole() {
    let config = config_with(
        Limits { kept_owner_key_updates: ONE_UPDATE, max_hosted_epochs: KEPT, ..state_limits() },
        KeyLocation::InLibrary,
    );
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, LINKS + 1);
    let updates = links_of(&groups);
    join(&mut nodes[FIRST].core, &groups[1], 0);
    // The record of the Group of the first epoch fails, so that no further update is dropped.
    let write_but_groups = |host: &mut Core<'_>| {
        while let Some(polled) = poll_record(host) {
            let failed = polled.kind == RecordKind::HostedGroup;
            let status = if failed { Status::StorageFailed } else { Status::Ok };
            host.confirm_store(polled.store_id, status.value(), 0).unwrap();
            event_kinds(host);
        }
    };
    load_kept(&mut nodes[HOST], &groups[..=2], 0);
    let host = &mut nodes[HOST].core;
    for (kind, bytes) in groups[2].host_records() {
        load(host, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    host.start_session(START).unwrap();
    write_but_groups(host);
    give(host, &anyone(), &updates[2]).unwrap();
    write_but_groups(host);
    sent_by(&mut nodes[HOST]);
    let announcement = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    give_to(&mut nodes, HOST, FIRST, &announcement).unwrap();
    let host = &mut nodes[HOST].core;
    let first = host.poll_transmit().unwrap().unwrap();
    let mut lent = first.part.to_vec();
    let length = usize::try_from(first.message_length).unwrap();
    // They are tried again with the next update, and written; the update being lent is dropped.
    let last = &updates[LINKS];
    assert_eq!(give(host, &anyone(), last), Err(Status::Discarded));
    write_records(host);
    let dropped = groups[1].epoch;
    assert!(host.served_groups().update(dropped).is_none() && host.transmit.as_ref().unwrap().lends(dropped.into()));
    assert_eq!(give(host, &anyone(), last), Err(Status::Discarded));
    assert_eq!(discarded_by(host), Rule::Capacity);
    while lent.len() < length {
        lent.extend_from_slice(host.poll_transmit().unwrap().unwrap().part);
    }
    assert_leads_through(&host_line_in(&lent).unwrap(), &groups[1..=2]);
    give(host, &anyone(), last).unwrap();
}

#[test]
fn the_rest_of_a_packet_sealed_as_it_is_lent_goes_with_the_pipe_of_its_session() {
    let config = lending(TEST_MESSAGE_PART);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = members_epochs_behind(&mut memories, config, 0);
    // The certificate, and the state request it brings.
    let sent = sent_by(&mut nodes[HOST]);
    let first = nodes[FIRST].device();
    for certificate in
        sent.iter().filter(|sent| matches!(sent.destination, Destination::Device { device, .. } if device == first))
    {
        give_to(&mut nodes, FIRST, HOST, &certificate.bytes).unwrap_err();
    }
    let request = sent_by(&mut nodes[FIRST]);
    give_to(&mut nodes, HOST, FIRST, &request[0].bytes).unwrap();
    let second = nodes[SECOND].device();
    let host = &mut nodes[HOST].core;
    host.poll_transmit().unwrap().unwrap();
    let slot = slot_of(host, &first);
    assert!(host.transmit.as_ref().unwrap().is_sealed_for(slot));
    let other = slot_of(host, &second);
    host.end_pipe(other);
    assert!(host.transmit.is_some());
    host.end_pipe(slot);
    assert!(host.transmit.is_none());
}

/// The host between two epochs, on the group state of the first of the groups, with the first member
/// moved by the same update and the second, which did not hear of it, still in the first epoch; their
/// sessions and pipes made.
fn host_between_epochs(memories: &mut [Memory], config: Config) -> (Vec<Node<'_>>, Vec<TestGroup>) {
    let mut nodes = nodes_in(memories, config);
    let groups = epochs(&nodes, 1);
    for member in [FIRST, SECOND] {
        join(&mut nodes[member].core, &groups[0], u16::try_from(member).unwrap());
    }
    host_joins(&mut nodes[HOST].core, &groups[0]);
    let (mut nodes, _, first_round) = settle_first_round(nodes, groups[0].clone());
    let update = groups[0].owner_key_update(&groups[1]);
    for node in [HOST, FIRST] {
        give(&mut nodes[node].core, &anyone(), &update).unwrap();
        write_records(&mut nodes[node].core);
        nodes[node].take_events();
    }
    settle(&mut nodes);
    give_to(&mut nodes, HOST, SECOND, &from_node(&first_round, SECOND)).unwrap();
    settle(&mut nodes);
    (nodes, groups)
}

/// The peer that `node` holds of node `of`.
fn peer_of<'n>(nodes: &'n [Node<'_>], node: usize, of: usize) -> &'n Peer {
    let slot = slot_of(&nodes[node].core, &nodes[of].device());
    nodes[node].core.peer_table[slot].peer.as_ref().unwrap()
}

#[test]
fn a_host_that_took_an_update_alone_serves_the_members_of_both_epochs() {
    let config = lending(TEST_MESSAGE_PART);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, groups) = host_between_epochs(&mut memories, config);
    let state = nodes[HOST].core.state();
    assert_eq!((state.epoch, state.group_state_number, state.role), (groups[1].epoch, EARLIER, Role::Host));
    for (member, group) in [(FIRST, &groups[1]), (SECOND, &groups[0])] {
        let peer = peer_of(&nodes, HOST, member);
        assert!(peer.pipe.keys.is_some());
        assert_eq!(peer.epoch, group.epoch);
    }
    // The packets that name a group state are of the one of their number in the epoch of their key: the
    // host has that of the second member's pipe alone (format 9.5, 9.11, 9.13).
    assert_eq!((peer_of(&nodes, HOST, FIRST).lines_sent, peer_of(&nodes, HOST, SECOND).lines_sent > 0), (0, true));
    let (first, second, host) = (nodes[FIRST].device(), nodes[SECOND].device(), nodes[HOST].device());
    let open = |nodes: &mut [Node<'_>], to: &KeyReference| {
        nodes[HOST].core.open_transfer(MESSAGE_TIME, to.as_bytes(), TRANSFER_LENGTH, PROTOCOL).map(|_| ())
    };
    assert_eq!(open(&mut nodes, &first), Err(Status::NotReady));
    assert_eq!(open(&mut nodes, &second), Ok(()));
    let own_line = groups[0].own_line_record(0);
    let record = decode_own_line(&own_line, &config).unwrap();
    let named_line = NamedLine { line: record.line.line, name: record.name.unwrap() };
    let contents = [
        PacketContent::StateRequest(StateRequestPacketContent { group_state_number: EARLIER }),
        PacketContent::Line(LinePacketContent { group_state_number: EARLIER, named_line }),
        PacketContent::Setup(SetupPacketContent {
            group_state_number: EARLIER,
            transfer_number: 1,
            max_transfer_length: TRANSFER_LENGTH,
            application_protocol: PROTOCOL,
        }),
    ];
    for content in contents {
        let packet = sealed_by(&mut nodes[FIRST].core, &host, &content);
        assert_eq!(give_to(&mut nodes, HOST, FIRST, &packet), Err(Status::Discarded), "{content:?}");
        assert_eq!(discarded_by(&nodes[HOST].core), Rule::GroupStateNumber, "{content:?}");
    }
}

#[test]
fn a_host_between_epochs_goes_on_from_its_records() {
    let config = lending(TEST_MESSAGE_PART);
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, 1);
    join(&mut nodes[FIRST].core, &groups[1], 0);
    join(&mut nodes[SECOND].core, &groups[0], 1);
    // The Group of the later epoch, and the group state of the one before (format 6.5).
    let full = (RecordKind::FullGroupState, groups[0].full_group_state_record());
    load_kept(&mut nodes[HOST], &groups, 0);
    for (kind, bytes) in [(RecordKind::Group, groups[1].group_record()), full] {
        load(&mut nodes[HOST].core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    nodes[HOST].core.start_session(START).unwrap();
    write_records(&mut nodes[HOST].core);
    let state = nodes[HOST].core.state();
    assert_eq!((state.epoch, state.group_state_number, state.role), (groups[1].epoch, EARLIER, Role::Host));
    let sent = sent_by(&mut nodes[HOST]);
    assert_eq!(sent.len(), 1);
    let announcement = poll_message(&mut nodes[SECOND].core).unwrap().bytes;
    give_to(&mut nodes, HOST, SECOND, &announcement).unwrap();
    // The member holds the group state of the host: it is owed no HostLine.
    let answers = sent_by(&mut nodes[HOST]);
    assert!(answers.iter().all(|sent| host_line_in(&sent.bytes).is_none()), "{}", answers.len());
    give_to(&mut nodes, SECOND, HOST, &answers[0].bytes).unwrap();
    settle(&mut nodes);
    write_records(&mut nodes[SECOND].core);
    assert!(nodes[SECOND].core.state().ready);
}

#[test]
fn a_host_that_took_an_update_alone_brings_a_member_to_its_group_state_of_the_epoch_before() {
    let config = lending(TEST_MESSAGE_PART);
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, 1);
    let later = numbered(groups[0].clone(), LATER);
    for member in [FIRST, SECOND] {
        join(&mut nodes[member].core, &groups[0], u16::try_from(member).unwrap());
    }
    host_joins(&mut nodes[HOST].core, &later);
    give(&mut nodes[HOST].core, &anyone(), &groups[0].owner_key_update(&groups[1])).unwrap();
    write_records(&mut nodes[HOST].core);
    for _ in 0..ROUNDS {
        settle(&mut nodes);
        for node in &mut nodes {
            write_records(&mut node.core);
        }
    }
    let state = nodes[SECOND].core.state();
    assert_eq!((state.epoch, state.group_state_number), (groups[0].epoch, LATER));
}

#[test]
fn a_part_of_a_message_with_updates_is_no_longer_than_the_configuration_says() {
    let suite = first_suite();
    let lengths = [ONE_BYTE, TEST_MESSAGE_PART, u32::MAX].map(|part| {
        let config = lending(part);
        let members = u16::try_from(config.limits().max_hosted_members).unwrap();
        message_part_length(suite, config.limits(), members, WITHOUT_UPDATES)
    });
    let updates = usize::try_from(KEPT).unwrap() + 1;
    let longest = updates * longest_kept_update(suite) + WITHOUT_UPDATES;
    assert_eq!(
        lengths,
        [ONE_BYTE, TEST_MESSAGE_PART]
            .map(|part| usize::try_from(part).unwrap())
            .into_iter()
            .chain([longest])
            .collect::<Vec<_>>()[..]
    );
}

#[test]
fn a_state_request_names_a_number_of_the_epoch_of_its_session() {
    let config = lending(TEST_MESSAGE_PART);
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, _) = members_epochs_behind(&mut memories, config, 0);
    // A later number of an earlier epoch is an earlier group state (format 5).
    let request = PacketContent::StateRequest(StateRequestPacketContent { group_state_number: u32::MAX - 1 });
    let host = nodes[HOST].device();
    let packet = sealed_by(&mut nodes[FIRST].core, &host, &request);
    give_to(&mut nodes, HOST, FIRST, &packet).unwrap();
    assert!(peer_of(&nodes, HOST, FIRST).update_owed.is_some());
}

#[test]
fn two_sessions_of_one_boot_count_in_two_epochs_are_evidence_and_one_session_is_of_one_epoch() {
    let limits = Limits { max_copied_keys: TEST_COPIED_KEYS, ..*lending(TEST_MESSAGE_PART).limits() };
    let config = config_with(limits, KeyLocation::InLibrary);
    let mut memories = memories(&config, DEVICES);
    let mut nodes = nodes_in(&mut memories, config);
    let groups = epochs(&nodes, LINKS);
    join(&mut nodes[FIRST].core, &groups[0], 0);
    load_kept(&mut nodes[HOST], &groups, 0);
    host_joins(&mut nodes[HOST].core, &groups[LINKS]);
    let earlier = poll_message(&mut nodes[FIRST].core).unwrap().bytes;
    give_to(&mut nodes, HOST, FIRST, &earlier).unwrap();
    // The same session named in the next epoch.
    let session = session_in(&earlier);
    let moved = signed_again(&nodes[FIRST], &groups[1], &SessionAnnouncement { epoch: groups[1].epoch, ..session });
    let moved = with_line_of(&earlier, &moved);
    assert_eq!(give_to(&mut nodes, HOST, FIRST, &moved), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[HOST].core), Rule::Epoch);
    // Another session there, under the boot count of the first.
    let later = second_session(&nodes[FIRST], &groups[1], &moved);
    give_to(&mut nodes, HOST, FIRST, &later).unwrap();
    let written = write_records(&mut nodes[HOST].core);
    let expected = evidence_between(&nodes[FIRST].public, (&groups[0], &earlier), (&groups[1], &later));
    let evidence = written.iter().find(|(kind, _)| *kind == RecordKind::CopiedKeyEvidence).unwrap();
    assert!(evidence.1.ends_with(&expected));
}

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of a group member that takes an update unavailable packet (format 9.8; C.3): it
//! reports it once, keeps all it holds and goes on, asks that host for no group state in that
//! session, and waits for the owner key updates from anyone.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::events::{EVENT_KIND_EPOCH_CHANGED, EVENT_KIND_SESSION_STARTED, EVENT_KIND_UPDATE_UNAVAILABLE};
use super::names::{Role, Rule};
use super::unit_behind::{UNAVAILABLE_LENGTH, sent_by};
use super::unit_chain::{FIRST_LINE, host_line_with, links_of, ready_nodes_with, write_records};
use super::unit_group_support::{TEST_EPOCH, TestGroup};
use super::unit_packets_support::sealed_by;
use super::unit_pipes_support::*;
use super::unit_session_support::START;
use super::unit_state::{EARLIER, LATER, anyone, host_line_message, numbered, state_config};
use super::unit_support::*;
use crate::codec::{PacketContent, PacketKind, StateRequestPacketContent, UpdateUnavailablePacketContent};
use crate::status::Status;

/// The epochs after the one held.
const LINKS: usize = 1;

/// A message made from the groups of the epochs.
type MessageOf<'a> = &'a dyn Fn(&[TestGroup]) -> Vec<u8>;

/// The nodes of the tests and the groups of the epoch they hold and of the next.
fn ready_nodes(memories: &mut [Memory]) -> (Vec<Node<'_>>, Vec<TestGroup>) {
    ready_nodes_with(memories, state_config(), LINKS)
}

/// The host tells the first group member that it no longer keeps the owner key updates it needs.
fn tell(nodes: &mut [Node<'_>]) -> Result<(), Status> {
    let first = nodes[FIRST].device();
    let content = PacketContent::UpdateUnavailable(UpdateUnavailablePacketContent);
    let packet = sealed_by(&mut nodes[HOST].core, &first, &content);
    give_to(nodes, FIRST, HOST, &packet)
}

/// Whether the first group member waits for owner key updates.
fn waits(nodes: &[Node<'_>]) -> bool {
    nodes[FIRST].core.state().waits_for_owner_key_updates
}

#[test]
fn a_member_reports_that_its_updates_are_missing_once_and_goes_on() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, _) = ready_nodes(&mut memories);
    let before = nodes[FIRST].core.state();
    assert!(!before.waits_for_owner_key_updates);
    tell(&mut nodes).unwrap();
    let after = nodes[FIRST].core.state();
    assert_eq!(after.state_version, before.state_version + 1);
    let expected = super::CoreState { waits_for_owner_key_updates: true, state_version: after.state_version, ..before };
    assert_eq!(after, expected, "nothing else changes");
    assert_eq!(nodes[FIRST].event_kinds(), [EVENT_KIND_UPDATE_UNAVAILABLE]);
    assert_eq!(poll_record(&mut nodes[FIRST].core), None, "it is kept in memory alone");
    // A further one changes nothing and is not reported again.
    tell(&mut nodes).unwrap();
    assert_eq!(nodes[FIRST].core.state(), after);
    assert!(nodes[FIRST].event_kinds().is_empty());
}

#[test]
fn a_packet_without_room_for_its_event_is_taken_when_it_comes_again() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, _) = ready_nodes(&mut memories);
    fill_events(&mut nodes[FIRST].core);
    assert_eq!(tell(&mut nodes), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Capacity);
    assert!(!waits(&nodes));
    nodes[FIRST].core.poll_event().unwrap().unwrap();
    tell(&mut nodes).unwrap();
    assert!(waits(&nodes));
}

#[test]
fn a_member_that_waits_asks_the_host_for_nothing_until_its_next_session() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, _) = ready_nodes(&mut memories);
    tell(&mut nodes).unwrap();
    nodes[FIRST].core.owe_state_request(TEST_EPOCH, LATER);
    assert!(collect(&mut nodes).is_empty());
    // In its next session it asks as before, and still waits.
    nodes[FIRST].core.start_session(START).unwrap();
    assert!(waits(&nodes));
    assert!(!nodes[FIRST].core.missing_updates.withholds_state_request());
    nodes[FIRST].event_kinds();
    settle(&mut nodes);
    write_records(&mut nodes[FIRST].core);
    settle(&mut nodes);
    assert!(!nodes[FIRST].core.state_request_owed);
    // Told so in that session too, it does not report it again.
    nodes[FIRST].event_kinds();
    tell(&mut nodes).unwrap();
    assert!(nodes[FIRST].event_kinds().is_empty());
    nodes[FIRST].core.owe_state_request(TEST_EPOCH, LATER);
    assert!(collect(&mut nodes).is_empty());
}

#[test]
fn a_member_waits_until_an_owner_key_update_or_a_later_group_state_comes() {
    // An owner key update on its own.
    let mut first_memories = memories(&state_config(), DEVICES);
    let (mut nodes, groups) = ready_nodes(&mut first_memories);
    tell(&mut nodes).unwrap();
    nodes[FIRST].event_kinds();
    give(&mut nodes[FIRST].core, &anyone(), &links_of(&groups)[0]).unwrap();
    assert!(waits(&nodes), "until it has moved");
    write_records(&mut nodes[FIRST].core);
    assert!(!waits(&nodes));
    assert_eq!(nodes[FIRST].event_kinds(), [EVENT_KIND_EPOCH_CHANGED, EVENT_KIND_SESSION_STARTED]);
    // A later group state, of the next epoch or of its own.
    let later_epoch =
        |groups: &[TestGroup]| host_line_with(&host_line_message(&groups[LINKS], FIRST_LINE), &links_of(groups));
    let own_epoch = |groups: &[TestGroup]| host_line_message(&numbered(groups[0].clone(), LATER), FIRST_LINE);
    let messages: [MessageOf<'_>; 2] = [&later_epoch, &own_epoch];
    for message in messages {
        let mut memories = memories(&state_config(), DEVICES);
        let (mut nodes, groups) = ready_nodes(&mut memories);
        tell(&mut nodes).unwrap();
        give(&mut nodes[FIRST].core, &anyone(), &message(&groups)).unwrap();
        write_records(&mut nodes[FIRST].core);
        assert_eq!(nodes[FIRST].core.state().group_state_number, Some(LATER));
        assert!(!waits(&nodes));
        assert!(!nodes[FIRST].core.missing_updates.withholds_state_request());
    }
}

#[test]
fn a_member_that_stops_or_starts_again_waits_no_longer() {
    let mut first_memories = memories(&state_config(), DEVICES);
    let (mut nodes, groups) = ready_nodes(&mut first_memories);
    tell(&mut nodes).unwrap();
    give(&mut nodes[FIRST].core, &anyone(), &groups[0].group_closure()).unwrap();
    write_records(&mut nodes[FIRST].core);
    assert_eq!(nodes[FIRST].core.state().role, Role::Stopped);
    assert!(!waits(&nodes));
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, _) = ready_nodes(&mut memories);
    tell(&mut nodes).unwrap();
    nodes[FIRST].core.wipe().unwrap();
    assert!(!waits(&nodes));
}

#[test]
fn only_the_host_of_the_group_state_held_tells_of_missing_updates() {
    let mut memories = memories(&state_config(), DEVICES);
    let (mut nodes, _) = ready_nodes(&mut memories);
    let first = nodes[FIRST].device();
    let content = PacketContent::UpdateUnavailable(UpdateUnavailablePacketContent);
    assert_eq!(content.kind(), PacketKind::UpdateUnavailable);
    let packet = sealed_by(&mut nodes[SECOND].core, &first, &content);
    assert_eq!(give_to(&mut nodes, FIRST, SECOND, &packet), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::PacketKindForKey);
    assert!(!waits(&nodes));
    // The host answers a state request with that packet only while it keeps nothing that leads to its
    // group state: here it keeps it, answers with the group state, and the group member does not wait.
    let host = nodes[HOST].device();
    let request = PacketContent::StateRequest(StateRequestPacketContent { group_state_number: EARLIER });
    let request = sealed_by(&mut nodes[FIRST].core, &host, &request);
    give_to(&mut nodes, HOST, FIRST, &request).unwrap();
    let answers = sent_by(&mut nodes[HOST]);
    let [answer] = &answers[..] else { panic!("{} messages in answer", answers.len()) };
    assert_ne!(answer.bytes.len(), UNAVAILABLE_LENGTH);
    let before = nodes[FIRST].core.state();
    give_to(&mut nodes, FIRST, HOST, &answer.bytes).unwrap();
    assert_eq!(nodes[FIRST].core.state(), before);
    assert!(nodes[FIRST].event_kinds().is_empty());
    assert!(sent_by(&mut nodes[HOST]).is_empty(), "the request is answered once");
}

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of a group member all of whose places for sessions are taken when a device it holds no
//! session of announces itself: while it holds sessions of devices that have not shown their lines in the
//! group state held, it forgets these and begins a new session (format 7.1, 7.2, 7.5).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::config::{Config, Limits};
use super::names::{KeyLocation, Rule};
use super::peers::Peer;
use super::unit_group_support::TestGroup;
use super::unit_new_state::first_takes;
use super::unit_pipes_support::*;
use super::unit_session_support::{confirm_records, join, poll_message};
use super::unit_state::{
    EARLIER, LATER, anyone, confirm_with, fields_of, host_joins, host_line_message, numbered, state_config,
    state_limits,
};
use super::unit_support::*;
use crate::codec::{LineIndex, Number};
use crate::status::Status;

/// A third group member, which only the later group state names.
const THIRD: usize = 3;
/// The devices of the tests: those of most tests and the third member.
const WITH_THIRD: usize = 4;
/// The lines of the first and second member, in the earlier group state and in one that names all.
const FIRST_LINE: LineIndex = LineIndex::FIRST;
const SECOND_LINE: LineIndex = LineIndex::of(1);
/// The places for sessions of the first member: for the host and one more device.
const PLACES: u32 = 2;

/// The configuration of the first member.
fn small_config() -> Config {
    config_with(Limits { max_peers: PLACES, ..state_limits() }, KeyLocation::InLibrary)
}

/// The memories of the devices.
fn four_memories() -> Vec<Memory> {
    let mut memories = memories(&state_config(), WITH_THIRD);
    memories[FIRST] = Memory::new(&small_config(), PIPE_FILL_BYTE);
    memories
}

/// The group state [`LATER`] of the devices `members` of `nodes`, in this order, with the host at its line.
fn later_of(nodes: &[Node<'_>], members: &[usize]) -> TestGroup {
    let keys: Vec<Vec<u8>> = members.iter().map(|member| nodes[*member].public.clone()).collect();
    numbered(TestGroup::new(first_suite(), &keys, HOST_LINE), LATER)
}

/// The first member with every place taken, by the host and the second member, whose line in the group
/// state held it does not hold: the four devices, and that group state, which names the devices `members` in
/// this order. The third member has begun its session in it.
fn every_place_taken<'m>(memories: &'m mut [Memory], members: &[usize]) -> (Vec<Node<'m>>, TestGroup) {
    let mut nodes: Vec<Node<'m>> = memories
        .iter_mut()
        .enumerate()
        .map(|(position, memory)| {
            let config = if position == FIRST { small_config() } else { state_config() };
            device_core(memory, config, position)
        })
        .collect();
    let earlier = numbered(group_of(&nodes[..DEVICES], HOST_LINE), EARLIER);
    join(&mut nodes[FIRST].core, &earlier, FIRST_LINE);
    join(&mut nodes[SECOND].core, &earlier, SECOND_LINE);
    host_joins(&mut nodes[HOST].core, &earlier);
    assert_eq!(settle(&mut nodes[..DEVICES]), []);
    let later = later_of(&nodes, members);
    first_takes(&mut nodes, &later, FIRST_LINE, fields_of(&later));
    let line = members.iter().position(|member| *member == THIRD).unwrap();
    join(&mut nodes[THIRD].core, &later, LineIndex::at(line).unwrap());
    assert!(peer(&nodes, FIRST, SECOND).unwrap().place_unknown);
    assert!(!peer(&nodes, FIRST, HOST).unwrap().place_unknown);
    // The events so far are not looked at.
    nodes[FIRST].event_kinds();
    // What the first sends of itself in the later group state is lost.
    while poll_message(&mut nodes[FIRST].core).is_some() {}
    (nodes, later)
}

/// What node `node` holds of the session of node `other`.
fn peer<'n>(nodes: &'n [Node<'_>], node: usize, other: usize) -> Option<&'n Peer> {
    let core = &nodes[node].core;
    core.peer_slot(nodes[other].device().as_bytes()).and_then(|slot| core.peer_table[slot].peer.as_ref())
}

/// The announcement the third member sends of its session, beside its line.
fn announcement_of_third(nodes: &mut [Node<'_>]) -> Vec<u8> {
    poll_message(&mut nodes[THIRD].core).unwrap().bytes
}

/// Passes messages among the nodes `among` until none of them sends, and gives the node and the check of
/// each message discarded; what they send to others is lost.
fn settle_among(nodes: &mut [Node<'_>], among: &[usize]) -> Vec<(usize, Rule)> {
    let (mut discarded, mut rounds) = (Vec::new(), Rounds::default());
    loop {
        rounds.begin();
        let mut passed = Vec::new();
        for from in among {
            while let Some(sent) = poll_message(&mut nodes[*from].core) {
                passed.push(Passed { from: *from, destination: sent.destination, bytes: sent.bytes });
            }
            nodes[*from].take_events();
        }
        if passed.is_empty() {
            return discarded;
        }
        for message in &passed {
            for to in among.iter().copied().filter(|to| *to != message.from) {
                if reaches(nodes, message, to) && give_to(nodes, to, message.from, &message.bytes).is_err() {
                    discarded.push((to, discarded_by(&nodes[to].core)));
                }
            }
        }
    }
}

/// Checks that nodes `one` and `other` hold the keys of one pipe, in both directions.
fn assert_pipe_between(nodes: &[Node<'_>], one: usize, other: usize) {
    for (from, to) in [(one, other), (other, one)] {
        let send = &peer(nodes, from, to).unwrap().pipe.keys.as_ref().unwrap().send;
        let receive = peer(nodes, to, from).unwrap().pipe.keys.as_ref().unwrap().receive.as_ref().unwrap();
        assert_eq!(send.key_pointer(), receive.keys.key_pointer(), "from node {from} to node {to}");
    }
}

/// Gives the first member the announcement of the third, for which it has no place, and checks that it
/// begins a new session and has forgotten the second member, but not the host.
fn assert_new_session_for_third(nodes: &mut [Node<'_>]) {
    let boot_count = nodes[FIRST].core.state().boot_count;
    let message = announcement_of_third(nodes);
    assert_eq!(give_to(nodes, FIRST, THIRD, &message), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Capacity);
    assert_eq!(nodes[FIRST].core.state().boot_count, boot_count.map(|number| number.plus(1)));
    assert!(peer(nodes, FIRST, SECOND).is_none());
    assert!(peer(nodes, FIRST, THIRD).is_none(), "the announcement is not taken");
    assert!(peer(nodes, FIRST, HOST).unwrap().pipe.keys.is_none(), "its pipe ended with the session");
    confirm_records(&mut nodes[FIRST].core);
}

#[test]
fn a_new_device_takes_the_place_of_one_that_the_group_state_names_no_more() {
    let mut memories = four_memories();
    let (mut nodes, _) = every_place_taken(&mut memories, &[FIRST, THIRD, HOST]);
    assert_new_session_for_third(&mut nodes);
    // The second member still holds the earlier group state and its session.
    let boot_count = nodes[FIRST].core.state().boot_count;
    settle_among(&mut nodes, &[FIRST, SECOND, THIRD]);
    assert_pipe_between(&nodes, FIRST, THIRD);
    assert!(peer(&nodes, FIRST, SECOND).is_none());
    assert_eq!(nodes[FIRST].core.state().boot_count, boot_count, "no session after it");
}

#[test]
fn a_member_whose_session_was_forgotten_makes_a_new_pipe_from_both_sides() {
    let mut memories = four_memories();
    let (mut nodes, later) = every_place_taken(&mut memories, &[FIRST, SECOND, HOST, THIRD]);
    let of_first = nodes[FIRST].core.state().boot_count;
    let of_second = nodes[SECOND].core.state().boot_count;
    let held = peer(&nodes, SECOND, FIRST).unwrap();
    assert_eq!(held.boot_count, of_first.unwrap());
    assert!(held.pipe.keys.is_some(), "the second still holds the pipe with the session that ends");
    assert_new_session_for_third(&mut nodes);
    give(&mut nodes[SECOND].core, &anyone(), &host_line_message(&later, SECOND_LINE)).unwrap();
    confirm_with(&mut nodes[SECOND].core, Status::Ok);
    settle_among(&mut nodes, &[FIRST, SECOND]);
    assert_pipe_between(&nodes, FIRST, SECOND);
    assert_eq!(peer(&nodes, SECOND, FIRST).unwrap().boot_count, of_first.unwrap().plus(1));
    assert_eq!(nodes[SECOND].core.state().boot_count, of_second, "in its own session as before");
}

#[test]
fn with_every_line_held_a_device_without_a_place_is_refused_and_the_session_goes_on() {
    let mut memories = four_memories();
    let (mut nodes, later) = every_place_taken(&mut memories, &[FIRST, SECOND, HOST, THIRD]);
    give(&mut nodes[SECOND].core, &anyone(), &host_line_message(&later, SECOND_LINE)).unwrap();
    confirm_with(&mut nodes[SECOND].core, Status::Ok);
    settle_among(&mut nodes, &[FIRST, SECOND]);
    assert!(!peer(&nodes, FIRST, SECOND).unwrap().place_unknown);
    let boot_count = nodes[FIRST].core.state().boot_count;
    let message = announcement_of_third(&mut nodes);
    // However often it comes.
    for _ in 0..PLACES {
        assert_eq!(give_to(&mut nodes, FIRST, THIRD, &message), Err(Status::Discarded));
        assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Capacity);
        assert_eq!(nodes[FIRST].core.state().boot_count, boot_count);
        assert!(poll_message(&mut nodes[FIRST].core).is_none());
        assert!(poll_record(&mut nodes[FIRST].core).is_none());
        assert_pipe_between(&nodes, FIRST, SECOND);
    }
}

#[test]
fn one_group_state_brings_one_new_session_at_most() {
    let mut memories = four_memories();
    let (mut nodes, later) = every_place_taken(&mut memories, &[FIRST, SECOND, HOST, THIRD]);
    assert_new_session_for_third(&mut nodes);
    let boot_count = nodes[FIRST].core.state().boot_count;
    settle_among(&mut nodes, &[FIRST, THIRD]);
    assert_pipe_between(&nodes, FIRST, THIRD);
    // The second member comes back when the place is taken.
    give(&mut nodes[SECOND].core, &anyone(), &host_line_message(&later, SECOND_LINE)).unwrap();
    confirm_with(&mut nodes[SECOND].core, Status::Ok);
    let refused = settle_among(&mut nodes, &[FIRST, SECOND]);
    assert!(refused.contains(&(FIRST, Rule::Capacity)));
    assert!(peer(&nodes, FIRST, SECOND).is_none());
    assert_eq!(nodes[FIRST].core.state().boot_count, boot_count);
    assert_pipe_between(&nodes, FIRST, THIRD);
}

#[test]
fn the_host_finds_room_in_the_same_way() {
    let mut memories = four_memories();
    let (mut nodes, _) = every_place_taken(&mut memories, &[FIRST, SECOND, HOST, THIRD]);
    // The third member has the place the host had.
    let slot = slot_of(&nodes[FIRST].core, &nodes[HOST].device());
    nodes[FIRST].core.forget_peer(slot);
    let message = announcement_of_third(&mut nodes);
    give_to(&mut nodes, FIRST, THIRD, &message).unwrap();
    let boot_count = nodes[FIRST].core.state().boot_count;
    nodes[HOST].core.start_session(MESSAGE_TIME).unwrap();
    confirm_records(&mut nodes[HOST].core);
    let of_host = poll_message(&mut nodes[HOST].core).unwrap().bytes;
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &of_host), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Capacity);
    assert_eq!(nodes[FIRST].core.state().boot_count, boot_count.map(|number| number.plus(1)));
    assert!(peer(&nodes, FIRST, SECOND).is_none());
    assert!(peer(&nodes, FIRST, THIRD).is_some(), "the session of a device whose line is held stays");
    confirm_records(&mut nodes[FIRST].core);
    give_to(&mut nodes, FIRST, HOST, &of_host).unwrap();
    assert!(peer(&nodes, FIRST, HOST).is_some());
}

#[test]
fn an_announcement_that_fails_a_check_brings_no_new_session() {
    let mut memories = four_memories();
    let (mut nodes, _) = every_place_taken(&mut memories, &[FIRST, SECOND, HOST, THIRD]);
    let boot_count = nodes[FIRST].core.state().boot_count;
    let mut message = announcement_of_third(&mut nodes);
    // The signature of the announcement is the last field.
    *message.last_mut().unwrap() ^= 1;
    assert_eq!(give_to(&mut nodes, FIRST, THIRD, &message), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Signature);
    assert_eq!(nodes[FIRST].core.state().boot_count, boot_count);
    assert!(peer(&nodes, FIRST, SECOND).unwrap().place_unknown, "its session is held as before");
}

#[test]
fn a_session_that_cannot_begin_forgets_no_device() {
    let mut memories = four_memories();
    let (mut nodes, _) = every_place_taken(&mut memories, &[FIRST, SECOND, HOST, THIRD]);
    let boot_count = nodes[FIRST].core.state().boot_count;
    let message = announcement_of_third(&mut nodes);
    fill_records(&mut nodes[FIRST].core);
    // The announcement is discarded as it is when the session begins (`api.md` 4.1).
    assert_eq!(give_to(&mut nodes, FIRST, THIRD, &message), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Capacity);
    assert_eq!(nodes[FIRST].core.state().boot_count, boot_count);
    assert!(peer(&nodes, FIRST, SECOND).unwrap().pipe.keys.is_some());
}

#[test]
fn a_device_at_the_largest_boot_count_stops_instead() {
    let mut memories = four_memories();
    let (mut nodes, _) = every_place_taken(&mut memories, &[FIRST, SECOND, HOST, THIRD]);
    nodes[FIRST].core.boot_count = Some(Number::LAST);
    let message = announcement_of_third(&mut nodes);
    assert_eq!(give_to(&mut nodes, FIRST, THIRD, &message), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::Capacity);
    assert_eq!(nodes[FIRST].event_kinds(), [super::events::EVENT_KIND_STOPPED]);
    assert_eq!(nodes[FIRST].core.peer_count(), 0);
}

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the event about two group states under one number (goal 2; format 7.4): a device reports
//! once that the owner key of its epoch signed another group state than the one it holds, and goes on.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::events::Event;
use super::names::{Role, Rule};
use super::unit_group_support::{TEST_EPOCH, TestGroup, key_pair};
use super::unit_packets_support::device_private;
use super::unit_pipes_support::*;
use super::unit_session_support::join;
use super::unit_state::{
    EARLIER, LATER, anyone, confirm_with, host_line_message, members_behind, number_and_ready, numbered,
    renamed_members_behind, sealed_between, settle_apart, update_with,
};
use super::unit_support::*;
use crate::codec::{LineIndex, Number};
use crate::crypto::{Signer, suite_crypto};
use crate::status::Status;

/// The group state number after [`LATER`].
const AHEAD: Number = LATER.plus(1);
/// Two display names that no line of the group of the tests has.
const OTHER_NAMES: [&[u8]; 2] = [b"another device", b"a third device"];
/// The line of the first group member, which the tests give the messages.
const OWN_LINE: LineIndex = LineIndex::FIRST;

/// `group` with `name` as the display name of the second group member: another group state under the same
/// number, signed with the same owner key.
fn conflicting(group: &TestGroup, name: &[u8]) -> TestGroup {
    let mut other = group.clone();
    other.lines[SECOND].name = name.to_vec();
    other.sign();
    other
}

/// Gives the first group member the `HostLine` of the group state of `group`, which it discards by `rule`
/// and writes nothing.
fn refuse(node: &mut Node<'_>, group: &TestGroup, rule: Rule) {
    let message = host_line_message(group, OWN_LINE);
    assert_eq!(give(&mut node.core, &anyone(), &message), Err(Status::Discarded));
    assert_eq!(discarded_by(&node.core), rule);
    assert!(poll_record(&mut node.core).is_none(), "nothing is written");
}

/// What an event about conflicting group states says: the epoch, the number and the role, and the bytes
/// it lends.
type Reported = ((u16, Number, Role), [Vec<u8>; 3]);

/// The events about conflicting group states that `node` has now, polled with every other event.
fn reported(node: &mut Node<'_>) -> Vec<Reported> {
    let mut events = Vec::new();
    while let Some((event, _)) = node.core.poll_event().unwrap() {
        if let Event::ConflictingGroupState {
            epoch,
            group_state_number,
            role,
            own_name,
            group_name,
            application_data_hash,
        } = event
        {
            let lent = [own_name, group_name, application_data_hash].map(|place| node.core.event_bytes(place).to_vec());
            events.push(((epoch, group_state_number, role), lent));
        }
    }
    events
}

/// Two group members and the host on the group state [`LATER`], with its display names, and their group.
fn ready_members(memories: &mut [Memory]) -> (Vec<Node<'_>>, TestGroup) {
    let (mut nodes, later) = members_behind(memories);
    settle_apart(&mut nodes);
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    settle_apart(&mut nodes);
    assert_eq!(number_and_ready(&nodes, FIRST), (Some(LATER), true));
    nodes[FIRST].take_events();
    (nodes, later)
}

#[test]
fn a_member_reports_another_group_state_under_the_number_it_holds_once_and_goes_on() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = ready_members(&mut memories);
    let before = nodes[FIRST].core.state();
    // The first comes from the host itself, in an update.
    let host_private = device_private(&nodes[HOST].core);
    let update =
        update_with(&host_private, &conflicting(&later, OTHER_NAMES[0]), FIRST, |parts| parts.number = LATER.get());
    let packet = sealed_between(&mut nodes, HOST, FIRST, &update);
    assert_eq!(give_to(&mut nodes, FIRST, HOST, &packet), Err(Status::Discarded));
    assert_eq!(discarded_by(&nodes[FIRST].core), Rule::ConflictingGroupState);
    assert!(poll_record(&mut nodes[FIRST].core).is_none(), "nothing is written");
    // The event is of the group state held, and changes nothing but the version of the state.
    let after = nodes[FIRST].core.state();
    assert_eq!(after, super::CoreState { state_version: before.state_version + 1, ..before });
    let (own_name, group_name) = nodes[FIRST].core.held_names();
    let lent = [own_name.to_vec(), group_name.to_vec(), later.application_data_hash.clone()];
    assert_eq!(lent[0], later.lines[FIRST].name);
    assert!(!lent[1].is_empty());
    assert_eq!(reported(&mut nodes[FIRST]), [((TEST_EPOCH, LATER, Role::Member), lent)]);

    // Neither the same group state nor a third one under that number is reported again.
    for name in OTHER_NAMES {
        refuse(&mut nodes[FIRST], &conflicting(&later, name), Rule::ConflictingGroupState);
    }
    assert_eq!(reported(&mut nodes[FIRST]), []);
    assert_eq!(nodes[FIRST].core.state(), after);

    // A later group state is taken as before, and one that conflicts with it is reported.
    let ahead = numbered(later, AHEAD);
    give(&mut nodes[FIRST].core, &anyone(), &host_line_message(&ahead, OWN_LINE)).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    assert_eq!(reported(&mut nodes[FIRST]), []);
    refuse(&mut nodes[FIRST], &conflicting(&ahead, OTHER_NAMES[0]), Rule::ConflictingGroupState);
    let [(state, _)] = &reported(&mut nodes[FIRST])[..] else { panic!("not one event") };
    assert_eq!(*state, (TEST_EPOCH, AHEAD, Role::Member));
}

#[test]
fn only_a_group_state_signed_with_the_owner_key_of_the_epoch_under_the_number_held_is_reported() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = ready_members(&mut memories);
    let mut unsigned = conflicting(&later, OTHER_NAMES[0]);
    *unsigned.state.last_mut().unwrap() ^= 1;
    let (private, public) = key_pair(suite_crypto(first_suite()).unwrap(), Signer::Owner);
    let of_another_key = conflicting(&later, OTHER_NAMES[0]).with_owner_key(private, public);
    let earlier = conflicting(&numbered(later.clone(), EARLIER), OTHER_NAMES[0]);
    let refused = [
        (unsigned, Rule::Signature),
        (of_another_key, Rule::OwnerKey),
        (earlier, Rule::GroupStateNumber),
        (later, Rule::GroupStateNumber),
    ];
    for (group, rule) in refused {
        refuse(&mut nodes[FIRST], &group, rule);
        assert_eq!(reported(&mut nodes[FIRST]), [], "{rule:?}");
    }
}

#[test]
fn a_conflict_without_room_for_its_event_is_reported_when_it_is_seen_again() {
    let mut memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = ready_members(&mut memories);
    let other = conflicting(&later, OTHER_NAMES[0]);
    fill_events(&mut nodes[FIRST].core);
    let before = nodes[FIRST].core.state();
    refuse(&mut nodes[FIRST], &other, Rule::ConflictingGroupState);
    assert_eq!(nodes[FIRST].core.state(), before);
    assert_eq!(reported(&mut nodes[FIRST]), [], "nothing waits for room");
    refuse(&mut nodes[FIRST], &other, Rule::ConflictingGroupState);
    assert_eq!(reported(&mut nodes[FIRST]).len(), 1);
}

#[test]
fn a_conflict_is_reported_once_though_the_display_names_come_after_it_and_again_after_a_restart() {
    let mut line_memories = memories(&host_config(), DEVICES);
    let (mut nodes, later) = renamed_members_behind(&mut line_memories);
    let other = conflicting(&later, OTHER_NAMES[0]);
    // A HostLine brings the group state without the display names, and that of the device has changed.
    give(&mut nodes[FIRST].core, &anyone(), &host_line_message(&later, OWN_LINE)).unwrap();
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    refuse(&mut nodes[FIRST], &other, Rule::ConflictingGroupState);
    let lent = [Vec::new(), Vec::new(), later.application_data_hash.clone()];
    assert_eq!(reported(&mut nodes[FIRST]), [((TEST_EPOCH, LATER, Role::Member), lent)]);
    // The names of the same group state are written after it.
    settle(&mut nodes);
    confirm_with(&mut nodes[FIRST].core, Status::Ok);
    settle(&mut nodes);
    assert!(!nodes[FIRST].core.held_names().0.is_empty());
    refuse(&mut nodes[FIRST], &other, Rule::ConflictingGroupState);
    assert_eq!(reported(&mut nodes[FIRST]), []);

    // No record has what was reported.
    let mut restarted_memories = memories(&host_config(), DEVICES);
    let mut restarted = nodes_in(&mut restarted_memories, host_config());
    join(&mut restarted[FIRST].core, &later, OWN_LINE);
    refuse(&mut restarted[FIRST], &other, Rule::ConflictingGroupState);
    assert_eq!(reported(&mut restarted[FIRST]).len(), 1);
}

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the display names that a device reports after it started from its records
//! (`CPB_EVENT_GROUP_DISPLAY_NAMES`): once for each start, a group member and a host alike.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::Core;
use super::events::{EVENT_KIND_GROUP_STATE_ACCEPTED, EVENT_KIND_STOPPED, Event};
use super::names::{RecordKind, Role};
use super::records::{ONLY_INDEX, encode_removed};
use super::store::StoreQueue;
use super::unit_group_support::{FIRST_GENERATION, TestGroup};
use super::unit_pipes_support::*;
use super::unit_session_support::{SESSION_LOAD_PART, START, join};
use super::unit_state::{EARLIER, LATER, anyone, confirm_with, host_joins, host_line_message, numbered, state_config};
use super::unit_support::*;
use crate::codec::{LineIndex, Number};
use crate::status::Status;

/// The line of the first group member.
const FIRST_LINE: LineIndex = LineIndex::FIRST;
/// Bytes of `CPB_RECORD_REMOVED`: its header and a number.
const REMOVED_LENGTH: usize = 8;

/// The display names one event gives: the epoch and the number of their group state, the role of the device, its
/// own name, that of the group and the application data hash.
type Names = (u16, Number, Role, [Vec<u8>; 3]);

/// The kinds of the events of `core`, polled now, and what each `CPB_EVENT_GROUP_DISPLAY_NAMES` among them gives.
fn polled_names(core: &mut Core<'_>) -> (Vec<u32>, Vec<Names>) {
    let (mut kinds, mut names) = (Vec::new(), Vec::new());
    while let Some((event, _)) = core.poll_event().unwrap() {
        kinds.push(event.kind());
        if let Event::GroupDisplayNames {
            epoch,
            group_state_number,
            role,
            own_name,
            group_name,
            application_data_hash,
        } = event
        {
            let lent = [own_name, group_name, application_data_hash].map(|place| core.event_bytes(place).to_vec());
            names.push((epoch, group_state_number, role, lent));
        }
    }
    (kinds, names)
}

/// The names `core`, of the role `role`, holds of `group`.
fn names_held(core: &Core<'_>, group: &TestGroup, role: Role) -> Names {
    let (own_name, group_name) = core.held_names();
    assert!(!own_name.is_empty() && !group_name.is_empty());
    let lent = [own_name.to_vec(), group_name.to_vec(), group.application_data_hash.clone()];
    (group.epoch, group.group_state_number, role, lent)
}

/// The first group member of `nodes` is given its records of `group`.
fn give_records(nodes: &mut [Node<'_>], group: &TestGroup) {
    for (kind, bytes) in group.member_records(FIRST_LINE) {
        load(&mut nodes[FIRST].core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
}

#[test]
fn a_device_reports_the_names_of_its_records_once_after_its_start() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let group = group_of(&nodes, HOST_LINE);
    join(&mut nodes[FIRST].core, &group, FIRST_LINE);
    host_joins(&mut nodes[HOST].core, &group);
    for (node, role) in [(FIRST, Role::Member), (HOST, Role::Host)] {
        let core = &mut nodes[node].core;
        let held = names_held(core, &group, role);
        assert_eq!(polled_names(core).1, [held], "{role:?}");
        core.start_session(MESSAGE_TIME).unwrap();
        confirm_with(core, Status::Ok);
        assert_eq!(polled_names(core).1, [], "a later session of the same start: {role:?}");
    }
}

#[test]
fn a_refused_start_reports_no_names_and_the_next_one_does() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let group = group_of(&nodes, HOST_LINE);
    give_records(&mut nodes, &group);
    let core = &mut nodes[FIRST].core;
    fill_records(core);
    assert_eq!(core.start_session(START), Err(Status::Capacity));
    assert_eq!(polled_names(core), (vec![], vec![]));
    StoreQueue::unqueue(core.store_table, |_| true);
    core.start_session(START).unwrap();
    let held = names_held(core, &group, Role::Member);
    assert_eq!(polled_names(core).1, [held]);
}

#[test]
fn the_names_of_the_records_wait_for_room_and_yield_to_a_later_group_state() {
    for overtaken in [false, true] {
        let mut memories = memories(&state_config(), DEVICES);
        let mut nodes = nodes_in(&mut memories, state_config());
        let group = numbered(group_of(&nodes, HOST_LINE), EARLIER);
        let core = &mut nodes[FIRST].core;
        fill_events(core);
        join(core, &group, FIRST_LINE);
        let mut held = names_held(core, &group, Role::Member);
        assert!(core.names_to_report.is_some(), "the names wait for room");
        if overtaken {
            let later = host_line_message(&numbered(group, LATER), FIRST_LINE);
            give(core, &anyone(), &later).unwrap();
            confirm_with(core, Status::Ok);
            // The names stayed: they are reported of the later group state alone.
            held.1 = LATER;
        }
        let (kinds, names) = polled_names(core);
        assert_eq!(kinds.contains(&EVENT_KIND_GROUP_STATE_ACCEPTED), overtaken, "{kinds:?}");
        assert_eq!(names, [held]);
    }
}

#[test]
fn a_member_whose_records_have_no_names_reports_them_once_the_host_gives_them() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let group = group_of(&nodes, HOST_LINE);
    let unnamed = [
        (RecordKind::Group, group.group_record()),
        (RecordKind::GroupState, group.group_state_record_of(FIRST_GENERATION, false)),
        (RecordKind::OwnLine, group.own_line_record_of(FIRST_LINE, FIRST_GENERATION, false)),
        (RecordKind::HostLine, group.host_line_record()),
    ];
    let core = &mut nodes[FIRST].core;
    for (kind, bytes) in unnamed {
        load(core, kind, &bytes, SESSION_LOAD_PART).unwrap();
    }
    core.start_session(START).unwrap();
    confirm_with(core, Status::Ok);
    assert_eq!(polled_names(core).1, []);
    join(&mut nodes[SECOND].core, &group, LineIndex::at(SECOND).unwrap());
    host_joins(&mut nodes[HOST].core, &group);
    settle(&mut nodes);
    let core = &mut nodes[FIRST].core;
    confirm_with(core, Status::Ok);
    let held = names_held(core, &group, Role::Member);
    assert_eq!(polled_names(core).1, [held]);
}

#[test]
fn a_device_that_stops_at_its_start_reports_no_names() {
    let mut memories = memories(&state_config(), DEVICES);
    let mut nodes = nodes_in(&mut memories, state_config());
    let group = group_of(&nodes, HOST_LINE);
    give_records(&mut nodes, &group);
    let mut removed = [0; REMOVED_LENGTH];
    encode_removed(group.group_state_number.plus(1), &mut removed).unwrap();
    let core = &mut nodes[FIRST].core;
    load_at(core, RecordKind::Removed, ONLY_INDEX, &removed, SESSION_LOAD_PART).unwrap();
    assert_eq!(core.start_session(START), Err(Status::Stopped));
    assert_eq!(polled_names(core), (vec![EVENT_KIND_STOPPED], vec![]));
}

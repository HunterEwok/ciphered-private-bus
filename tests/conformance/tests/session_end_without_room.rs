// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The session lifetime of a group member ends while its application has not answered the store requests that hold
//! every place of `max_queued_outputs`, so that the record of the next session has none (api.md 5.2, 10). The end of
//! the session lifetime begins the next session all the same (format 7.1, C.3), at the latest when the core is told
//! the time after a place is free, and the application calls no `cpb_core_start_session`: until then the core gives a
//! deadline, by which the application knows when to tell it the time (api.md 4.2), returns `CPB_STATUS_CAPACITY` when
//! it is told, and stays in the session it is in.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{group_with_members, settle_network, state_of, step};
use cpb_conformance::manage::{Change, approve_in_flight};
use cpb_conformance::observe::{require_suites, required, supported_suites};
use cpb_conformance::runs::{member_at, send_transfer};
use cpb_conformance::waiting::FEWEST_QUEUED_OUTPUTS;
use cpb_conformance::without_room::{EndedSession, deadline_of, has_no_place_left, start_with_places};
use cpb_conformance::{Failure, check};
use cpb_simulator::{Participant, World};
use cpb_sys::cpb_status;

/// The seed of every run in this file.
const SEED: u64 = 0x4E4F_5F52_4F4F_4D5F;
/// The group members: the one whose session ends and another, with which it holds a pipe.
const MEMBERS: usize = 2;
/// The name of the group in the group state that the member records when its session ends.
const LATER_GROUP_NAME: &[u8] = b"later name";
const SECTION: &str = "format 7.1, C.3; api.md 4.2, 5.2";

/// A group member takes a group state, whose three records take every place its core has, and its session lifetime
/// ends before the application has answered one of them. Once it has, and has told the time where the core asks for
/// it, the member is in its next session and becomes ready again.
///
/// Requirement: T-084
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_session_that_ends_without_room_is_followed_by_another() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/session_end_without_room.rs::\
                        a_session_that_ends_without_room_is_followed_by_another";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, MEMBERS)?;
        let member = group.members.first().ok_or("the group has no member")?.device;
        start_with_places(&mut world, member, FEWEST_QUEUED_OUTPUTS)?;
        settle_network(&mut world, TEST)?;

        world.stores_held.push(member);
        approve_in_flight(&mut world, TEST, &group, &[Change::GroupName(LATER_GROUP_NAME)])?;
        settle_network(&mut world, TEST)?;
        let is_full = has_no_place_left(&world, member);
        let deadline = deadline_of(&world, member);
        step(
            &world,
            TEST,
            "api.md 5.2, 10",
            "a group member that takes a group state asks to store as many records as its core has places, and its \
             session has a deadline",
            &format!("every place is taken {is_full}, deadline {deadline:?}"),
            is_full && deadline.is_some(),
        )?;
        let ended = EndedSession::at_the_deadline(&mut world, member)?.ok_or("the session has no deadline")?;
        let (observed, held) = ended.goes_on(&mut world)?;
        let expected = "a core that is told that the session lifetime has ended, and has no place for the record of \
                        the next session, returns CPB_STATUS_CAPACITY and stays in the session, with the same deadline";
        step(&world, TEST, "api.md 4.2, 5.2, 10", expected, &observed, held)?;
        // The others hold the later group state by now and discard its packets; that it sends them shows its session.
        let mark = world.mark();
        let opened = send_transfer(&mut world, TEST, &member_at(&group, 0)?, &member_at(&group, 1)?)?;
        let sent = world.sent_since(Participant::Device(member), mark).len();
        step(
            &world,
            TEST,
            "api.md 4.2, 6.1",
            "the session goes on: the core opens a transfer in it and sends its packets",
            &format!("cpb_core_open_transfer {opened:?}, messages sent {sent}"),
            opened == cpb_status::CPB_STATUS_OK && sent > 0,
        )?;

        world.stores_held.clear();
        world.answer_held_stores(member)?;
        let observed = ended.told(&mut world)?;
        let has_begun = ended.has_a_next_one(&mut world)?;
        let deadline = deadline_of(&world, member);
        check(
            &world,
            required(
                TEST,
                &["T-084"],
                SECTION,
                "a group member whose session lifetime ended while its core had no place for the record of the next \
                 session, and whose application has now answered every store request: it has begun the next session, \
                 or gives a deadline at which it does",
            ),
            &observed,
            has_begun || deadline.is_some(),
        )?;
        if !has_begun {
            let time = deadline.map_or(world.now, |deadline| deadline.max(world.now));
            world.tell_time(member, time)?;
        }
        let observed = ended.told(&mut world)?;
        let has_begun = ended.has_a_next_one(&mut world)?;
        let deadline = deadline_of(&world, member);
        check(
            &world,
            required(
                TEST,
                &["T-084"],
                SECTION,
                "told the time after its application has answered every store request, it is in the next session, \
                 under a higher boot count, with CPB_EVENT_SESSION_STARTED and the deadline of that session",
            ),
            &observed,
            has_begun && deadline.is_some_and(|deadline| deadline > world.now),
        )?;
        settle_network(&mut world, TEST)?;
        let state = state_of(&mut world, member)?;
        check(
            &world,
            required(TEST, &["T-084"], "format 7.1, 9.6", "the group member becomes ready in its next session"),
            &format!("ready {}, group state {}", state.ready, state.group_state_number),
            state.ready,
        )?;
    }
    Ok(())
}

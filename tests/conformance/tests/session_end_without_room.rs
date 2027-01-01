// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The session lifetime of a group member ends while its application has not answered the store requests that hold
//! every place of `max_queued_outputs`, so that the record of the next session has none (api.md 5.2, 10). The session
//! ends at its time all the same: `cpb_core_handle_timeout` returns `CPB_STATUS_OK`, and nothing is sent or taken
//! under the keys of that session any more (api.md 4.2). The next session begins (format 7.1, C.3) in the first call
//! in which there is a place, at the latest when the core is told the time after that, and the application calls no
//! `cpb_core_start_session`: while there is none, that call returns `CPB_STATUS_CAPACITY`.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, Member, group_with_members, new_device, settle_network, state_of, step, step_ok,
};
use cpb_conformance::manage::{Change, FormerHost, approve_in_flight, move_host};
use cpb_conformance::observe::{require_suites, required, supported_suites};
use cpb_conformance::runs::{
    FIRST_DATA_PACKET, RUN_TRANSFER_LENGTH, member_at, open_run_transfer, run_suite, send_run_packet,
};
use cpb_conformance::waiting::FEWEST_QUEUED_OUTPUTS;
use cpb_conformance::without_room::{EndedSession, deadline_of, has_no_place_left, start_with_places};
use cpb_conformance::{Failure, check};
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_record_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4E4F_5F52_4F4F_4D5F;
/// The group members: the one whose session ends and another, with which it holds a pipe.
const MEMBERS: usize = 2;
/// The name of the group in the group state that the member records when its session ends.
const LATER_GROUP_NAME: &[u8] = b"later name";
const SECTION: &str = "format 7.1, C.3; api.md 4.2, 5.2";

/// The packets of a transfer that `sender` opens to `receiver`, which have not reached it.
fn packets_held_back(
    world: &mut World,
    test: &str,
    sender: &Member,
    receiver: &Member,
) -> Result<Vec<Envelope>, Failure> {
    let (opened, transfer) = open_run_transfer(world, sender, receiver, RUN_TRANSFER_LENGTH)?;
    let sent = send_run_packet(world, sender, receiver, transfer, FIRST_DATA_PACKET, false)?;
    let is_sent = [opened, sent].iter().all(|status| *status == cpb_status::CPB_STATUS_OK);
    step(world, test, "api.md 6.1", "another member sends a transfer", &format!("{opened:?}, {sent:?}"), is_sent)?;
    Ok(world.take_in_flight())
}

/// The member, whose session is over, takes none of the `packets` and opens no transfer.
fn nothing_passes_under_its_keys(
    world: &mut World,
    test: &str,
    [member, other]: [&Member; 2],
    packets: &[Envelope],
) -> Result<(), Failure> {
    let participant = Participant::Device(member.device);
    let mark = world.mark();
    let mut given = Vec::new();
    for packet in packets {
        given.push(world.deliver_to(packet, participant)?.status);
    }
    let (opened, _) = open_run_transfer(world, member, other, RUN_TRANSFER_LENGTH)?;
    let taken = world.events_since(participant, mark).len();
    let sent = world.sent_since(participant, mark).len();
    let held = taken == 0
        && sent == 0
        && given.iter().all(|status| *status == cpb_status::CPB_STATUS_DISCARDED)
        && opened == cpb_status::CPB_STATUS_NOT_READY;
    let claim = required(
        test,
        &[],
        "api.md 4.2, 6.1, 6.2; format 7.1",
        "a device whose session lifetime has ended, and whose next session has not begun, discards the packets of \
         that session and gives CPB_STATUS_NOT_READY for a transfer",
    );
    let observed =
        format!("packets given {given:?}, events {taken}; cpb_core_open_transfer {opened:?}, messages sent {sent}");
    check(world, claim, &observed, held)
}

/// Its application answers every store request of `device`, whose session is over as `ended` says, and tells the time
/// where the core asks for it: the device is in its next session and becomes ready again.
fn begins_the_next_one(world: &mut World, test: &str, device: usize, ended: &EndedSession) -> Result<(), Failure> {
    world.stores_held.clear();
    world.answer_held_stores(device)?;
    let observed = ended.told(world)?;
    let has_begun = ended.has_a_next_one(world)?;
    let deadline = deadline_of(world, device);
    check(
        world,
        required(
            test,
            &["T-084"],
            SECTION,
            "a device whose session lifetime ended while its core had no place for the record of the next \
             session, and whose application has now answered every store request: it has begun the next session, \
             or gives a deadline at which it does",
        ),
        &observed,
        has_begun || deadline.is_some(),
    )?;
    if !has_begun {
        let time = deadline.map_or(world.now, |deadline| deadline.max(world.now));
        world.tell_time(device, time)?;
    }
    let observed = ended.told(world)?;
    let has_begun = ended.has_a_next_one(world)?;
    let deadline = deadline_of(world, device);
    check(
        world,
        required(
            test,
            &["T-084"],
            SECTION,
            "told the time after its application has answered every store request, it is in the next session, \
             under a higher boot count, with CPB_EVENT_SESSION_STARTED and the deadline of that session",
        ),
        &observed,
        has_begun && deadline.is_some_and(|deadline| deadline > world.now),
    )?;
    settle_network(world, test)?;
    let state = state_of(world, device)?;
    check(
        world,
        required(test, &["T-084"], "format 7.1, 9.6", "the device becomes ready in its next session"),
        &format!("ready {}, group state {}", state.ready, state.group_state_number),
        state.ready,
    )?;
    Ok(())
}

/// A group member takes a group state, whose three records take every place its core has, and its session lifetime
/// ends before the application has answered one of them: the session is over, and it begins none yet. Once it has, and
/// has told the time where the core asks for it, the member is in its next session and becomes ready again.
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

        let packets = packets_held_back(&mut world, TEST, &member_at(&group, 1)?, &member_at(&group, 0)?)?;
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
        let (observed, held) = ended.is_over(&mut world)?;
        let claim = required(
            TEST,
            &["T-084"],
            SECTION,
            "a core that is told that the session lifetime has ended, and has no place for the record of the next \
             session, returns CPB_STATUS_OK, is not ready and sends nothing",
        );
        check(&world, claim, &observed, held)?;
        nothing_passes_under_its_keys(&mut world, TEST, [&member_at(&group, 0)?, &member_at(&group, 1)?], &packets)?;
        let call = world.start_session(member)?;
        let (seen, is_still_over) = ended.is_over(&mut world)?;
        let claim = required(
            TEST,
            &[],
            "api.md 3.1, 5.2, 10",
            "cpb_core_start_session returns CPB_STATUS_CAPACITY while there is no place for the record of the session",
        );
        let held = call.status == cpb_status::CPB_STATUS_CAPACITY && is_still_over;
        check(&world, claim, &format!("{:?}; {seen}", call.status), held)?;

        begins_the_next_one(&mut world, TEST, member, &ended)?;
    }
    Ok(())
}

/// A host that could not be reached while another device became the host learns of it, and the records of the new
/// epoch take every place its core has. Until they are written it is the host of its own group state. Its session
/// lifetime ends before the application has answered: its session is over all the same, and it is ready no more
/// until the next one.
///
/// Requirement: T-083
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_session_of_a_former_host_ends_without_room() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/session_end_without_room.rs::the_session_of_a_former_host_ends_without_room";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let mut group = group_with_members(&mut world, TEST, suite, MEMBERS)?;
        let (former, new_host) = (group.host.device, member_at(&group, 0)?);
        start_with_places(&mut world, former, FEWEST_QUEUED_OUTPUTS)?;
        settle_network(&mut world, TEST)?;
        world.isolated.push(Participant::Device(former));
        move_host(&mut world, TEST, &mut group, &new_host, FormerHost::Stays)?;
        world.isolated.clear();
        let call = world.start_session(former)?;
        world.stores_held.push(former);
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        let is_full = has_no_place_left(&world, former);
        let role = state_of(&mut world, former)?.role;
        let deadline = deadline_of(&world, former);
        step(
            &world,
            TEST,
            "api.md 5.2, 10; format 11.6",
            "a former host that learns of the new one asks to store as many records as its core has places",
            &format!("role {role:?}, every place is taken {is_full}, deadline {deadline:?}"),
            is_full && deadline.is_some(),
        )?;
        let ended = EndedSession::at_the_deadline(&mut world, former)?.ok_or("the session has no deadline")?;
        let (observed, held) = ended.is_over(&mut world)?;
        let claim = required(
            TEST,
            &["T-083"],
            SECTION,
            "the core of a former host that is told that the session lifetime has ended, and has no place for the \
             record of the next session, returns CPB_STATUS_OK, is not ready and sends nothing",
        );
        check(&world, claim, &observed, held)?;
        let as_sender = Member { device: former, ..member_at(&group, 1)? };
        nothing_passes_under_its_keys(&mut world, TEST, [&as_sender, &member_at(&group, 1)?], &[])?;
        begins_the_next_one(&mut world, TEST, former, &ended)?;
    }
    Ok(())
}

/// How a host stands when new devices take the last places of its core.
#[derive(Clone, Copy, Debug)]
enum HostStands {
    /// It issued a certificate of its group state.
    WithACertificate,
    /// It took the next group state, and the write of the first certificate of it is not confirmed.
    WithoutACertificate,
}

/// New devices begin with codes of the host until every place of its core holds a record that its application has not
/// answered.
fn fill_with_admission_requests(world: &mut World, test: &str, group: &Group) -> Result<(), Failure> {
    let host = group.host.device;
    for number in 0..FEWEST_QUEUED_OUTPUTS {
        if has_no_place_left(world, host) {
            break;
        }
        let name = format!("new device {number}");
        let device = new_device(world, test, &name, group.suite)?;
        let (issued, code) = world.issue_bootstrapping_code(host, CODE_VALID_SECONDS, None)?;
        step_ok(world, test, "api.md 7.2, format 8.1", issued)?;
        let begun = world.start_bootstrapping(device, &code.code, name.as_bytes())?;
        step_ok(world, test, "api.md 7.2, format 8.2", begun)?;
        settle_network(world, test)?;
    }
    Ok(())
}

/// The admission requests of new devices take every place that the core of a host has, before its application has
/// answered one of them, and the session lifetime of the host ends: its session is over, with a certificate of its
/// group state or without one, and it is ready no more until the next one.
///
/// Requirement: T-083
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_session_of_a_host_ends_without_room() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/session_end_without_room.rs::the_session_of_a_host_ends_without_room";
    let suite = run_suite(TEST)?;
    for stands in [HostStands::WithACertificate, HostStands::WithoutACertificate] {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, MEMBERS)?;
        let host = group.host.device;
        start_with_places(&mut world, host, FEWEST_QUEUED_OUTPUTS)?;
        settle_network(&mut world, TEST)?;
        if matches!(stands, HostStands::WithoutACertificate) {
            world.left_unconfirmed.push((host, cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE));
            approve_in_flight(&mut world, TEST, &group, &[Change::GroupName(LATER_GROUP_NAME)])?;
            settle_network(&mut world, TEST)?;
        }
        world.stores_held.push(host);
        fill_with_admission_requests(&mut world, TEST, &group)?;
        let is_full = has_no_place_left(&world, host);
        let state = state_of(&mut world, host)?;
        let deadline = deadline_of(&world, host);
        step(
            &world,
            TEST,
            "api.md 5.2, 10",
            "a host holds as many records to write as its core has places, and is ready if it has a certificate",
            &format!("{stands:?}: ready {}, every place is taken {is_full}, deadline {deadline:?}", state.ready),
            is_full && deadline.is_some() && state.ready == matches!(stands, HostStands::WithACertificate),
        )?;
        let ended = EndedSession::at_the_deadline(&mut world, host)?.ok_or("the session has no deadline")?;
        let (observed, held) = ended.is_over(&mut world)?;
        let claim = required(
            TEST,
            &["T-083"],
            SECTION,
            "the core of a host that is told that the session lifetime has ended, and has no place for the record of \
             the next session, returns CPB_STATUS_OK, is not ready and sends nothing",
        );
        check(&world, claim, &format!("{stands:?}: {observed}"), held)?;
        nothing_passes_under_its_keys(&mut world, TEST, [&group.host, &member_at(&group, 1)?], &[])?;
        world.left_unconfirmed.clear();
        begins_the_next_one(&mut world, TEST, host, &ended)?;
    }
    Ok(())
}

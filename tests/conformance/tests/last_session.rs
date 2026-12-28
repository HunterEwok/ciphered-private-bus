// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A group member in the session under the largest boot count takes a message after which it would begin a new
//! session: an owner key update, or the group state after the one that ended a pipe (format 7.1). It has no session
//! left and stops (format 13.2). The call that gives it the message says what became of the message, and
//! `CPB_EVENT_STOPPED` says that the device stopped (api.md 3.3, 4.1); no call returns `CPB_STATUS_INTERNAL`.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::supported_suites;
use cpb_conformance::group::{
    Group, Member, admit_held_devices, bootstrap_with_host_code, event_kinds, hosted_group, new_device, reported,
    settle_network, state_of, step,
};
use cpb_conformance::largest_boot_count::{
    reach_the_largest_boot_count, record_near_the_largest_boot_count, start_near_the_largest_boot_count,
};
use cpb_conformance::manage::{Change, approve, update_owner_key_in_flight};
use cpb_conformance::observe::required;
use cpb_conformance::states::message_kind;
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_role, cpb_status, cpb_stop_reason};

/// The seed of every run in this file.
const SEED: u64 = 0x4E4F_5F53_4553_5349;
/// The names of the group member in its last session and of the other one.
const LAST_SESSION_NAME: &str = "member in its last session";
const OTHER_NAME: &str = "other member";
/// The display name of the group in the later group state.
const LATER_GROUP_NAME: &[u8] = b"later name";

/// The message after which a group member begins a new session (format 7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ending {
    /// An owner key update.
    OwnerKeyUpdate,
    /// The group state after the one in which no permission links it with the other member any more.
    StateAfterAnEndedPipe,
}

/// A group with two members that hold a pipe, one of them in the session under the largest boot count.
struct LastSession {
    world: World,
    group: Group,
    member: Member,
    other: Member,
}

fn last_session(test: &str, suite: cpb_cipher_suite) -> Result<LastSession, Failure> {
    let near_the_largest = record_near_the_largest_boot_count(test, suite)?;
    let mut world = World::new(SEED);
    let mut group = hosted_group(&mut world, test, suite)?;
    let device = new_device(&mut world, test, LAST_SESSION_NAME, suite)?;
    start_near_the_largest_boot_count(&mut world, test, device, near_the_largest)?;
    bootstrap_with_host_code(&mut world, test, &group, device, LAST_SESSION_NAME.as_bytes())?;
    let other = new_device(&mut world, test, OTHER_NAME, suite)?;
    bootstrap_with_host_code(&mut world, test, &group, other, OTHER_NAME.as_bytes())?;
    let admitted = admit_held_devices(&mut world, test, &mut group)?;
    let named = |position: usize| admitted.iter().find(|member| member.device == position).cloned();
    let member = named(device).ok_or("the member was not admitted")?;
    let other = named(other).ok_or("the other member was not admitted")?;
    reach_the_largest_boot_count(&mut world, test, device)?;
    Ok(LastSession { world, group, member, other })
}

impl LastSession {
    /// The two members hold a pipe no more: the group state they take next lets neither send to the other. The one
    /// in its last session goes on in it.
    fn end_the_pipe(&mut self, test: &str) -> Result<(), Failure> {
        let Self { world, group, member, other } = self;
        let changes = [(&*member, &*other), (&*other, &*member)].map(|(sender, receiver)| Change::Permission {
            sender: &sender.reference,
            receiver: &receiver.reference,
            allowed: false,
        });
        approve(world, test, group, &changes)?;
        let state = state_of(world, member.device)?;
        step(
            world,
            test,
            "format 7.1, 13.2",
            "a group member whose pipe with another ended goes on in its session under the largest boot count",
            &format!("role {:?}, boot count {}, ready {}", state.role, state.boot_count, state.ready),
            state.role == cpb_role::CPB_ROLE_MEMBER && state.boot_count == u32::MAX && state.ready,
        )
    }

    /// The group owner makes the change after which the member would begin a new session: gives what was observed of
    /// the member, and whether it stopped as the text says.
    fn stops_at(&mut self, test: &str, ending: Ending) -> Result<(String, bool), Failure> {
        if ending == Ending::StateAfterAnEndedPipe {
            self.end_the_pipe(test)?;
        }
        let Self { world, group, member, .. } = self;
        let participant = Participant::Device(member.device);
        let mark = world.mark();
        match ending {
            Ending::OwnerKeyUpdate => update_owner_key_in_flight(world, test, group)?,
            Ending::StateAfterAnEndedPipe => approve(world, test, group, &[Change::GroupName(LATER_GROUP_NAME)])?,
        }
        settle_network(world, test)?;
        let answers: Vec<_> = world
            .deliveries_since(participant, mark)
            .iter()
            .map(|(envelope, call)| (message_kind(&envelope.bytes), call.status))
            .collect();
        let [ok, discarded] = [cpb_status::CPB_STATUS_OK, cpb_status::CPB_STATUS_DISCARDED];
        let is_answered = answers.iter().any(|(_, status)| *status == ok)
            && answers.iter().all(|(_, status)| [ok, discarded].contains(status));
        let is_a_defect =
            world.logs_since(participant, mark).iter().any(|log| log.status == cpb_status::CPB_STATUS_INTERNAL);
        let has_begun = reported(world, participant, mark, cpb_event_kind::CPB_EVENT_SESSION_STARTED);
        let events = event_kinds(world, participant, mark);
        let is_reported = reported(world, participant, mark, cpb_event_kind::CPB_EVENT_STOPPED);
        let state = state_of(world, member.device)?;
        let observed = format!(
            "messages given to it {answers:?}; CPB_STATUS_INTERNAL logged {is_a_defect}; events: {events}; role {:?}, \
             stop reason {:?}, boot count {}",
            state.role, state.stop_reason, state.boot_count
        );
        let held = is_answered
            && !is_a_defect
            && !has_begun
            && is_reported
            && state.role == cpb_role::CPB_ROLE_STOPPED
            && state.stop_reason == cpb_stop_reason::CPB_STOP_BOOT_COUNT_EXHAUSTED;
        Ok((observed, held))
    }
}

/// A group member in the session under the largest boot count takes an owner key update, or the group state after the
/// one that ended its pipe with another member. Each ends its session, and it stops.
///
/// Requirement: F-033
/// Requirement: R-106
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_with_no_session_left_takes_the_message_and_stops() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/last_session.rs::a_member_with_no_session_left_takes_the_message_and_stops";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for ending in [Ending::OwnerKeyUpdate, Ending::StateAfterAnEndedPipe] {
            let mut last = last_session(TEST, suite)?;
            let (observed, held) = match last.stops_at(TEST, ending) {
                Ok((observed, held)) => (format!("{suite:?}, {ending:?}: {observed}"), held),
                Err(failure) => (format!("{suite:?}, {ending:?}: {failure:?}"), false),
            };
            let claim = required(
                TEST,
                &["F-033", "R-106"],
                "format 7.1, 13.2; api.md 3.3, 4.1",
                "a group member in the session under the largest boot count takes the message that ends this session: \
                 cpb_core_receive returns CPB_STATUS_OK for what it takes and CPB_STATUS_DISCARDED for what it \
                 discards, never CPB_STATUS_INTERNAL; it begins no other session and stops: CPB_EVENT_STOPPED, \
                 CPB_ROLE_STOPPED with CPB_STOP_BOOT_COUNT_EXHAUSTED",
            );
            record(&last.world, claim, &observed, held)?;
            if !held {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

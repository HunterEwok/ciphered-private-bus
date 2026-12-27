// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What two group members do when a group state withdraws the permissions that link them and the next one of the same
//! epoch gives them back (format 7.1). Each ends the pipe of the two once it holds a group state in which no permission
//! links them. The devices take the group states at different times, so one may still hold the pipe when they are linked
//! again. A group member that made an addressed session announcement for the pipe that ended therefore begins a new
//! session with the next group state instead of announcing the earlier one again, whether or not the pipe had its keys.
//! It begins one, not one with every group state after that; a device that made no such announcement begins none.
//!
//! Each of the two is a core, or one of them a captured device beside a core.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::announcements::{held_boot_count, is_announcement, release};
use cpb_conformance::captured::{holds_pipe_with, steps_named, steps_since};
use cpb_conformance::group::{
    NEXT_SESSION_LIFETIME_SECONDS, event_kinds, reported, settle_network, state_of, step, step_ok,
};
use cpb_conformance::manage::{Change, approve_in_flight};
use cpb_conformance::observe::{deliver_holding, held_group_state_update, require_suites, required, supported_suites};
use cpb_conformance::pairs::{FIRST, Pair, SECOND, Sides, TWO_DEVICES, answers_between, is_to, other_than};
use cpb_conformance::runs::member_at;
use cpb_conformance::{Failure, check, fail_if_any};
use cpb_simulator::{Envelope, Participant, Start};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind};

/// The seed of every run in this file.
const SEED: u64 = 0x4C49_4E4B_4544;
/// The number a captured device gives its first transfer.
const FIRST_TRANSFER: i128 = 1;
/// The new sessions of a device that lost a pipe, and of one that did not.
const ONE_NEW_SESSION: u32 = 1;
const NO_NEW_SESSION: u32 = 0;
const ALL_SIDES: [Sides; 3] = [Sides::BothCores, Sides::FirstCaptured, Sides::SecondCaptured];
/// Which of the two takes a group state after the other.
const LATE_ONES: [usize; TWO_DEVICES] = [FIRST, SECOND];

/// What a group state says of the permissions between the two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Permissions {
    /// Neither may send to the other: no permission links them.
    Withdrawn,
    /// Each may send to the other.
    Given,
    /// Only the first may send to the second: they are still linked.
    OneWay,
    /// As before; something else changes.
    Unchanged,
}

/// The two and what is counted of them.
struct Scene {
    pair: Pair,
    /// The number a captured device gives its next transfer.
    transfer_number: i128,
}

/// What a group state changed: the new sessions of the two and of the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NewSessions {
    of_the_two: [u32; TWO_DEVICES],
    of_the_host: u32,
}

/// The changes that say whether the first may send to the second and the second to the first.
fn permission_changes(
    [first, second]: &[Vec<u8>; TWO_DEVICES],
    [to_the_second, to_the_first]: [bool; TWO_DEVICES],
) -> Vec<Change<'_>> {
    vec![
        Change::Permission { sender: first, receiver: second, allowed: to_the_second },
        Change::Permission { sender: second, receiver: first, allowed: to_the_first },
    ]
}

impl Scene {
    fn new(test: &str, suite: cpb_cipher_suite, sides: Sides) -> Result<Self, Failure> {
        let mut scene = Self { pair: Pair::begin(SEED, test, suite, sides)?, transfer_number: FIRST_TRANSFER };
        scene.exchange_packets(test, "in their first sessions")?;
        Ok(scene)
    }

    /// How many sessions the two and the host began: the boot count of a core, which each new session raises by one.
    fn sessions_begun(&mut self) -> Result<([u32; TWO_DEVICES], u32), Failure> {
        let mut of_the_two = [0; TWO_DEVICES];
        for (place, begun) in of_the_two.iter_mut().enumerate() {
            let party = self.pair.party(place)?;
            *begun = match (party.participant, &party.captured) {
                (_, Some(device)) => {
                    let started = steps_named(&self.pair.world, device, 0, "session_started").len();
                    u32::try_from(started).unwrap_or(u32::MAX)
                }
                (Participant::Device(device), None) => state_of(&mut self.pair.world, device)?.boot_count,
                _ => return Err(Failure::from("a device of the pair is neither a core nor a captured device")),
            };
        }
        let host = self.pair.group.host.device;
        Ok((of_the_two, state_of(&mut self.pair.world, host)?.boot_count))
    }

    /// The key references of the two.
    fn references(&self) -> Result<[Vec<u8>; TWO_DEVICES], Failure> {
        Ok([self.pair.party(FIRST)?.reference, self.pair.party(SECOND)?.reference])
    }

    /// The group owner approves a group state with `permissions`. The device at the place `late` takes it, and all that
    /// was sent to it since, only when the others are done; without one, both have taken it before they hear each other.
    /// Gives the new sessions.
    fn take(&mut self, test: &str, permissions: Permissions, late: Option<usize>) -> Result<NewSessions, Failure> {
        let (before, host_before) = self.sessions_begun()?;
        let references = self.references()?;
        let changes = match permissions {
            Permissions::Withdrawn => permission_changes(&references, [false, false]),
            Permissions::Given => permission_changes(&references, [true, true]),
            Permissions::OneWay => permission_changes(&references, [true, false]),
            Permissions::Unchanged => vec![Change::SessionLifetime(NEXT_SESSION_LIFETIME_SECONDS)],
        };
        let sent_before = self.pair.world.seen.len();
        approve_in_flight(&mut self.pair.world, test, &self.pair.group, &changes)?;
        match late {
            Some(place) => self.keep_from(place, sent_before)?,
            None => self.keep_announcements(test)?,
        }
        settle_network(&mut self.pair.world, test)?;
        let (after, host_after) = self.sessions_begun()?;
        let mut of_the_two = after;
        for (after, before) in of_the_two.iter_mut().zip(before) {
            *after = after.saturating_sub(before);
        }
        Ok(NewSessions { of_the_two, of_the_host: host_after.saturating_sub(host_before) })
    }

    /// Delivers everything but what goes to the device at `place`, which gets it, in the order it was sent since
    /// `sent_before`, when the others have nothing more to say.
    fn keep_from(&mut self, place: usize, sent_before: usize) -> Result<(), Failure> {
        let world = &mut self.pair.world;
        let late = self.pair.parties.get(place).map(|party| party.participant).ok_or("no such device")?;
        world.isolated.push(late);
        let delivered = deliver_holding(world, |_| false);
        world.isolated.retain(|participant| *participant != late);
        delivered?;
        let sent: Vec<Envelope> = world.seen.iter().skip(sent_before).cloned().collect();
        for envelope in &sent {
            if world.recipients(envelope).contains(&late) {
                let _ = world.deliver_to(envelope, late)?;
            }
        }
        Ok(())
    }

    /// Delivers everything but the announcements of the two, which then arrive.
    fn keep_announcements(&mut self, test: &str) -> Result<(), Failure> {
        let [first, second] = self.pair.parties.each_ref().map(|party| party.participant);
        let kept = deliver_holding(&mut self.pair.world, |envelope| {
            is_announcement(envelope) && (envelope.from == first || envelope.from == second)
        })?;
        release(&mut self.pair.world, test, &kept)
    }

    /// Whether the device at `place` holds the pipe with the other.
    fn holds_the_pipe(&mut self, place: usize) -> Result<bool, Failure> {
        let (own, other) = (self.pair.party(place)?, self.pair.party(other_than(place))?);
        match (own.participant, &self.pair.captured, &own.captured) {
            (Participant::Device(device), ..) => {
                Ok(held_boot_count(&mut self.pair.world, device, &other.reference)?.is_some())
            }
            (_, Some(captured), Some(device)) => {
                holds_pipe_with(&mut self.pair.world, captured, device, &other.reference)
            }
            _ => Err(Failure::from("a device of the pair is neither a core nor a captured device")),
        }
    }

    /// Which of the two no longer hold the pipe.
    fn ended(&mut self) -> Result<[bool; TWO_DEVICES], Failure> {
        Ok([!self.holds_the_pipe(FIRST)?, !self.holds_the_pipe(SECOND)?])
    }

    /// Each of the two opens a transfer that the other takes: both have the keys of one pipe.
    fn exchange_packets(&mut self, test: &str, occasion: &str) -> Result<(), Failure> {
        let number = self.transfer_number;
        self.transfer_number = number.saturating_add(FIRST_TRANSFER);
        let taken =
            [self.pair.opens_a_transfer(test, FIRST, number)?, self.pair.opens_a_transfer(test, SECOND, number)?];
        let claim = required(
            test,
            &["R-106"],
            "format 7.1, 7.2, 9.5",
            "two group members whose permissions link them take the setup packets of each other",
        );
        check(&self.pair.world, claim, &format!("{occasion}: taken by the other {taken:?}"), taken == [true, true])
    }

    /// Checks the new sessions that a group state brought.
    fn check_new_sessions(
        &self,
        test: &str,
        occasion: &str,
        begun: NewSessions,
        expected: [u32; TWO_DEVICES],
        mark: usize,
    ) -> Result<(), Failure> {
        let claim = required(
            test,
            &["R-106"],
            "format 7.1, 7.5",
            "a group member that made an addressed session announcement in its session for a pipe that has ended, because \
             no permission links the two any more, begins one new session when it takes the next group state of the \
             epoch; without such a pipe, and at the host, a group state of the epoch begins none",
        );
        let mut told = Vec::new();
        for party in &self.pair.parties {
            told.push(match &party.captured {
                Some(device) => steps_since(&self.pair.world, device, mark),
                None => event_kinds(&self.pair.world, party.participant, mark),
            });
        }
        let observed = format!(
            "{occasion}: new sessions of the first and the second {:?}, expected {expected:?}, of the host {}; {}",
            begun.of_the_two,
            begun.of_the_host,
            told.join(" | ")
        );
        let holds = begun.of_the_two == expected && begun.of_the_host == NO_NEW_SESSION;
        check(&self.pair.world, claim, &observed, holds)
    }

    /// A group state withdraws the permissions; checks that it brought no new session and that all but the late device
    /// ended the pipe. Gives which of the two did.
    fn part(&mut self, test: &str, occasion: &str, late: Option<usize>) -> Result<[bool; TWO_DEVICES], Failure> {
        let mark = self.pair.world.mark();
        let begun = self.take(test, Permissions::Withdrawn, late)?;
        self.check_new_sessions(test, occasion, begun, [NO_NEW_SESSION; TWO_DEVICES], mark)?;
        let ended = self.ended()?;
        let claim = required(
            test,
            &[],
            "format 7.2",
            "a group member that takes a group state in which no permission links it with another ends their pipe once \
             it has the line of the other in that group state",
        );
        let in_time = ended.iter().enumerate().all(|(place, ended)| *ended || late == Some(place));
        check(&self.pair.world, claim, &format!("{occasion}: ended by the first and the second {ended:?}"), in_time)?;
        Ok(ended)
    }

    /// The next group state gives the permissions back or changes something else: the devices `ended` names begin one
    /// new session each.
    fn next(
        &mut self,
        test: &str,
        occasion: &str,
        (permissions, late): (Permissions, Option<usize>),
        ended: [bool; TWO_DEVICES],
    ) -> Result<(), Failure> {
        let mark = self.pair.world.mark();
        let begun = self.take(test, permissions, late)?;
        let expected = ended.map(|ended| if ended { ONE_NEW_SESSION } else { NO_NEW_SESSION });
        self.check_new_sessions(test, &format!("{occasion}, {permissions:?}"), begun, expected, mark)
    }

    /// The device at `place` begins a session, and nothing the second sends to the first alone arrives.
    fn begin_without_answers_of_the_second(&mut self, test: &str, place: usize) -> Result<(), Failure> {
        self.pair.begin_a_session(test, place)?;
        self.lose_answers_of_the_second(test)
    }

    /// The first begins a session in which it knows none of the second, and nothing the second sends to it alone
    /// arrives. A core loses its power for that: in a session begun otherwise it may answer the announcement of the
    /// second that it still holds (format 7.5). A captured device answers only what arrives.
    fn begin_knowing_no_session(&mut self, test: &str) -> Result<(), Failure> {
        match self.pair.party(FIRST)?.participant {
            Participant::Device(device) => {
                self.pair.world.lose_power(device)?;
                let call = self.pair.world.start_device(device, Start::default())?;
                step_ok(&self.pair.world, test, "api.md 3.1", call)?;
            }
            _ => self.pair.begin_a_session(test, FIRST)?,
        }
        self.lose_answers_of_the_second(test)
    }

    /// Delivers everything but what the second sends to the first alone.
    fn lose_answers_of_the_second(&mut self, test: &str) -> Result<(), Failure> {
        let (first, second) = (self.pair.party(FIRST)?, self.pair.party(SECOND)?.participant);
        let is_held = |envelope: &Envelope| envelope.from == second && is_to(envelope, &first);
        if deliver_holding(&mut self.pair.world, is_held)?.is_empty() {
            return Err(Failure::from(format!(
                "{test}: the second device sent the first no answer to a session announcement (format 7.2)"
            )));
        }
        Ok(())
    }
}

/// Runs `run` with each suite and with a core on either side.
fn in_every_scene(test: &str, run: impl Fn(&str, &mut Scene) -> Result<(), Failure>) -> Result<(), Failure> {
    in_scenes(test, &ALL_SIDES, run)
}

/// Runs `run` with each suite and each of `all_sides`.
fn in_scenes(
    test: &str,
    all_sides: &[Sides],
    run: impl Fn(&str, &mut Scene) -> Result<(), Failure>,
) -> Result<(), Failure> {
    let suites = supported_suites();
    require_suites(test, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        for &sides in all_sides {
            if let Err(failure) = Scene::new(test, suite, sides).and_then(|mut scene| run(test, &mut scene)) {
                failed.push(format!("{suite:?}, {sides:?}: {failure:?}"));
            }
        }
    }
    fail_if_any(test, SEED, &failed)
}

/// Whichever of the two takes the group state without the permissions last, and whichever takes the next one last, a
/// device whose pipe ended begins one new session with the next, the other none, and both have common keys. The group
/// state after that begins none.
///
/// Requirement: R-106
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_device_whose_pipe_ended_begins_a_session_with_the_next_group_state() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/permissions_given_back.rs::a_device_whose_pipe_ended_begins_a_session_with_the_next_group_state";
    in_every_scene(TEST, |test, scene| {
        for late_apart in LATE_ONES {
            for late_again in LATE_ONES {
                let occasion = format!("place {late_apart} parted last, place {late_again} linked last");
                let ended = scene.part(test, &occasion, Some(late_apart))?;
                scene.next(test, &occasion, (Permissions::Given, Some(late_again)), ended)?;
                scene.exchange_packets(test, &occasion)?;
                scene.next(test, &occasion, (Permissions::Unchanged, None), [false; TWO_DEVICES])?;
                scene.exchange_packets(test, &occasion)?;
            }
        }
        Ok(())
    })
}

/// The new session does not wait for the permissions: the next group state begins it also when it changes something
/// else. The one after it, which links the two again, begins none, for no pipe of the new session ended.
///
/// Requirement: R-106
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_state_that_does_not_link_the_two_begins_the_session_too() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/permissions_given_back.rs::a_group_state_that_does_not_link_the_two_begins_the_session_too";
    in_every_scene(TEST, |test, scene| {
        let occasion = "still parted";
        let ended = scene.part(test, occasion, None)?;
        scene.next(test, occasion, (Permissions::Unchanged, None), ended)?;
        scene.next(test, occasion, (Permissions::Unchanged, None), [false; TWO_DEVICES])?;
        scene.next(test, occasion, (Permissions::Given, None), [false; TWO_DEVICES])?;
        scene.exchange_packets(test, occasion)
    })
}

/// While one of the two may still send to the other, no pipe ends: a group state that withdraws one permission, and the
/// one that gives it back, begin no session, whichever device takes them last.
///
/// Requirement: R-106
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_state_that_ends_no_pipe_begins_no_session() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/permissions_given_back.rs::a_group_state_that_ends_no_pipe_begins_no_session";
    in_every_scene(TEST, |test, scene| {
        for late in LATE_ONES {
            let occasion = format!("place {late} last");
            for permissions in [Permissions::Unchanged, Permissions::OneWay, Permissions::Given] {
                scene.next(test, &occasion, (permissions, Some(late)), [false; TWO_DEVICES])?;
            }
            scene.exchange_packets(test, &occasion)?;
        }
        Ok(())
    })
}

/// The first answered a new session of the second, which took the answer and has the keys; the answer of the second was
/// lost. The pipe of the first ends before it held any keys, and it begins a new session all the same: the second, which
/// takes the group state without the permissions last, may still hold the keys made with the answer.
///
/// Requirement: R-106
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_pipe_that_ended_before_it_had_keys_counts_too() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/permissions_given_back.rs::a_pipe_that_ended_before_it_had_keys_counts_too";
    in_every_scene(TEST, |test, scene| {
        for late_apart in [None, Some(SECOND)] {
            for late_again in LATE_ONES {
                let occasion = format!("second parted last {}, place {late_again} linked last", late_apart.is_some());
                scene.begin_without_answers_of_the_second(test, SECOND)?;
                let [_, second_ended] = scene.part(test, &occasion, late_apart)?;
                scene.next(test, &occasion, (Permissions::Given, Some(late_again)), [true, second_ended])?;
                scene.exchange_packets(test, &occasion)?;
            }
        }
        Ok(())
    })
}

/// The first started and has heard nothing of the second since: it made no answer, so no other device can hold keys
/// made with one. It announces the same session with the next group state. The second answered it, and that answer
/// was lost: it begins a new session.
///
/// Requirement: R-106
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_device_that_made_no_answer_announces_its_session_again() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/permissions_given_back.rs::a_device_that_made_no_answer_announces_its_session_again";
    in_every_scene(TEST, |test, scene| {
        for late_again in LATE_ONES {
            let occasion = format!("no answer of the first, place {late_again} linked last");
            let mark = scene.pair.world.mark();
            scene.begin_knowing_no_session(test)?;
            let _ = scene.part(test, &occasion, None)?;
            let (first, second) = (scene.pair.party(FIRST)?, scene.pair.party(SECOND)?);
            let answers = answers_between(&scene.pair.world, &first, &second, mark).len();
            step(
                &scene.pair.world,
                test,
                "format 7.2, 7.5",
                "a device that has heard no session announcement of another since it started makes it no addressed \
                 session announcement",
                &format!("{occasion}: answers of the first {answers}"),
                answers == 0,
            )?;
            scene.next(test, &occasion, (Permissions::Given, Some(late_again)), [false, true])?;
            scene.exchange_packets(test, &occasion)?;
        }
        Ok(())
    })
}

/// The group state that gives the permissions back reaches the first in a group state update packet, which it asked the
/// host for. It takes the group state and begins the new session, in which it is not ready before it has a group state
/// certificate of that session: the one in the packet does not count.
///
/// Requirement: R-106
/// Requirement: T-062
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_group_state_in_a_packet_begins_the_session_too() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/permissions_given_back.rs::a_group_state_in_a_packet_begins_the_session_too";
    in_scenes(TEST, &[Sides::BothCores, Sides::SecondCaptured], |test, scene| {
        let [first_ended, _] = scene.part(test, "before the packet", None)?;
        let member = member_at(&scene.pair.group, FIRST)?;
        let device = Participant::Device(member.device);
        let references = scene.references()?;
        let changes = permission_changes(&references, [true, true]);
        let world = &mut scene.pair.world;
        approve_in_flight(world, test, &scene.pair.group, &changes)?;
        let update = held_group_state_update(world, scene.pair.group.host.device, &member)?;
        let mark = world.mark();
        let before = state_of(world, member.device)?.boot_count;
        let call = world.deliver_to(&update, device)?;
        let begun = state_of(world, member.device)?.boot_count.saturating_sub(before);
        let at_the_packet = event_kinds(world, device, mark);
        let took = reported(world, device, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
        let ready_at_once = reported(world, device, mark, cpb_event_kind::CPB_EVENT_READY);
        settle_network(world, test)?;
        let ready_then = reported(world, device, mark, cpb_event_kind::CPB_EVENT_READY);
        let claim = required(
            test,
            &["R-106", "T-062"],
            "format 7.1, 9.7, Appendix C; api.md 8.4",
            "a group member that takes a later group state of its epoch from a group state update packet, after a pipe of \
             its session has ended because no permission links the two devices any more, reports \
             CPB_EVENT_GROUP_STATE_ACCEPTED and begins one new session; it reports CPB_EVENT_READY only with a group \
             state certificate it takes in that session",
        );
        let observed = format!(
            "pipe ended {first_ended}; {} returned {:?}; new sessions {begun}; events at the packet: {at_the_packet}; \
             ready after the network settled {ready_then}",
            call.function, call.status
        );
        let holds = first_ended && call.is_ok() && begun == ONE_NEW_SESSION && took && !ready_at_once && ready_then;
        check(world, claim, &observed, holds)?;
        scene.exchange_packets(test, "after the packet")
    })
}

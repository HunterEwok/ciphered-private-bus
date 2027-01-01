// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A copy of a device announces a session under the boot count of a session that the device has not announced to all
//! yet, with a session public key of its own. Once the device announces its own, the two are the evidence that its key
//! is copied (format 7.3; goals, goal 8). The device has not announced its session because the write of its boot count
//! failed (api.md 5.2), or because it was bootstrapped in this session, which its bootstrapping messages announced to
//! the host alone, and its key, held outside the library, has signed no session announcement (api.md 5.4).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::announcements::{announced_by_a_second_holder, start_copy};
use cpb_conformance::captured::{Captured, device_with_held_key};
use cpb_conformance::catalog::update_owner_key;
use cpb_conformance::group::{
    approve_held_devices, bootstrap_with_host_code, group_with_members, hosted_group, settle_network, state_of, step,
    step_ok,
};
use cpb_conformance::observe::{
    announced_session, holds_record, require_suites, required, session_announcement, suite_lengths, supported_suites,
};
use cpb_conformance::states::{discard_claim, discards, message_kind, stays_stopped};
use cpb_conformance::{Failure, captured, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::world::Happening;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_cipher_suite, cpb_message_kind, cpb_record_kind, cpb_role, cpb_stop_reason, cpb_suite_lengths};

/// The seed of every run in this file.
const SEED: u64 = 0x4F4E_455F_434F_554E;
/// One core group member.
const ONE_MEMBER: usize = 1;
/// The address a message of anyone on the network comes from.
const ANYONE_ADDRESS: &[u8] = b"anyone";
const BOOT_COUNT: cpb_record_kind = cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED;
const EVIDENCE: cpb_record_kind = cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE;
const OWNER_KEY_UPDATE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE;
const SESSION_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT;

/// The session announcements that `device` sent since `mark`, each without what stands beside it.
fn announcements_since(world: &World, device: usize, mark: usize) -> Vec<Vec<u8>> {
    let sent = world.sent_since(Participant::Device(device), mark);
    sent.iter().filter_map(|envelope| session_announcement(&envelope.bytes).map(<[u8]>::to_vec)).collect()
}

/// The boot counts under which `device` announced a session to all since `mark`.
fn boot_counts_since(world: &World, device: usize, mark: usize, lengths: &cpb_suite_lengths) -> Vec<u32> {
    let announced = announcements_since(world, device, mark);
    announced.iter().filter_map(|bytes| announced_session(bytes, lengths)).map(|session| session.boot_count).collect()
}

/// Whether `device` has stopped for its own copied key and holds the evidence, and what was observed.
fn is_stopped(world: &mut World, device: usize) -> Result<(bool, String), Failure> {
    let state = state_of(world, device)?;
    let is_kept = holds_record(world, device, EVIDENCE);
    let observed = format!(
        "role {:?}, stop reason {:?}, boot count {}, evidence kept {is_kept}",
        state.role, state.stop_reason, state.boot_count
    );
    let has_stopped = state.role == cpb_role::CPB_ROLE_STOPPED
        && state.stop_reason == cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED
        && is_kept;
    Ok((has_stopped, observed))
}

/// What ended the last session of a group member, before the write of the boot count of its next one failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EndedBy {
    /// Its application asked for the next one.
    TheNextSession,
    /// An owner key update, which begins one in the next epoch.
    AnOwnerKeyUpdate,
}

const ENDS: [EndedBy; 2] = [EndedBy::TheNextSession, EndedBy::AnOwnerKeyUpdate];

/// The boot count under which the copy of the group member announces its session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Count {
    /// That of the last session of the group member, the highest it has written.
    OfTheLastSession,
    /// The next one, whose write failed.
    OfTheFailedWrite,
}

const COUNTS: [Count; 2] = [Count::OfTheLastSession, Count::OfTheFailedWrite];

/// The sessions the group member begins after its copy was made, so that the copy can reach the boot count of the
/// last of them with the session of an owner key update.
const SESSIONS_OF_THE_MEMBER: usize = 2;

/// A group member without a session, and a copy of it that the network does not reach.
struct Scene {
    world: World,
    device: usize,
    copy: usize,
    /// The announcement of the last session of the group member.
    last: Vec<u8>,
    /// The boot count of that session.
    last_count: u32,
}

/// A group member begins sessions, and a copy of it as many as it takes to announce one under `count`. Then the last
/// session of the group member ends, and the write of its next boot count fails: it has no session.
fn member_without_a_session(
    test: &str,
    suite: cpb_cipher_suite,
    ended_by: EndedBy,
    count: Count,
) -> Result<Scene, Failure> {
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, test, suite, ONE_MEMBER)?;
    let device = group.members.first().ok_or("the group has no member")?.device;
    world.isolated.push(Participant::Device(world.devices.len()));
    let (copy, _) = start_copy(&mut world, test, device)?;
    let later_sessions =
        usize::from(count == Count::OfTheFailedWrite) + usize::from(ended_by == EndedBy::TheNextSession);
    for _ in 0..later_sessions {
        let call = world.start_session(copy)?;
        step_ok(&world, test, "api.md 3.1", call)?;
    }
    // Nobody hears the copy.
    let _ = world.take_in_flight();
    for _ in 0..SESSIONS_OF_THE_MEMBER {
        let call = world.start_session(device)?;
        step_ok(&world, test, "api.md 3.1", call)?;
        settle_network(&mut world, test)?;
    }
    let from_the_beginning = 0;
    let last =
        announcements_since(&world, device, from_the_beginning).pop().ok_or("the member announced no session")?;
    let last_count = state_of(&mut world, device)?.boot_count;
    let mark = world.mark();
    world.fails_at_write.push((device, BOOT_COUNT));
    if ended_by == EndedBy::TheNextSession {
        let call = world.start_session(device)?;
        step_ok(&world, test, "api.md 3.1", call)?;
        settle_network(&mut world, test)?;
    } else {
        update_owner_key(&mut world, test, &group)?;
        let sent = world.sent_since(Participant::Device(group.host.device), mark);
        let is_update = |envelope: &&&Envelope| message_kind(&envelope.bytes) == Some(OWNER_KEY_UPDATE);
        let update = (*sent.iter().find(is_update).ok_or("the host sent no owner key update")?).clone();
        let taken = world.inject(Participant::Device(copy), &update.from_address, update.bytes)?;
        step_ok(&world, test, "format 6.5", taken)?;
        let _ = world.take_in_flight();
    }
    world.fails_at_write.clear();
    let announced = announcements_since(&world, device, mark).len();
    step(
        &world,
        test,
        "api.md 5.2",
        "a group member whose session ended and that could not write its next boot count announces no session",
        &format!("{ended_by:?}: session announcements {announced}"),
        announced == 0,
    )?;
    Ok(Scene { world, device, copy, last, last_count })
}

impl Scene {
    /// The last session announcement of the copy and its boot count; the copy has no power afterwards.
    fn announced_by_the_copy(&mut self, lengths: &cpb_suite_lengths) -> Result<(Envelope, u32), Failure> {
        let sent = self.world.sent_since(Participant::Device(self.copy), 0);
        let (heard, session) = sent
            .into_iter()
            .rev()
            .find_map(|envelope| announced_session(&envelope.bytes, lengths).map(|session| (envelope.clone(), session)))
            .ok_or("the copy announced no session")?;
        self.world.devices.get_mut(self.copy).ok_or("no such device")?.power_off();
        Ok((heard, session.boot_count))
    }
}

/// The copy of a group member announces a session under the boot count of the last session of the group member, or
/// under the one that the group member could not write. The group member, which has no session, is given that
/// announcement alone, its storage works again and its application starts the session again: it stops, its own key
/// copied, and holds the evidence.
///
/// Requirement: F-018
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_copy_heard_by_a_device_without_a_session_stops_it() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/copies_under_one_boot_count.rs::a_copy_heard_by_a_device_without_a_session_stops_it";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        for (ended_by, count) in ENDS.into_iter().flat_map(|ended_by| COUNTS.map(|count| (ended_by, count))) {
            if let Some(observed) = heard_without_a_session(TEST, suite, ended_by, count)? {
                failed.push(format!("{suite:?}: {observed}"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// One run of `a_copy_heard_by_a_device_without_a_session_stops_it`; gives what was observed if it is not as it says.
fn heard_without_a_session(
    test: &str,
    suite: cpb_cipher_suite,
    ended_by: EndedBy,
    count: Count,
) -> Result<Option<String>, Failure> {
    let lengths = suite_lengths(suite).ok_or("the library gives no lengths of a suite it supports")?;
    let mut scene = member_without_a_session(test, suite, ended_by, count)?;
    let (heard, boot_count) = scene.announced_by_the_copy(&lengths)?;
    let Scene { mut world, device, last_count, .. } = scene;
    step(
        &world,
        test,
        "format 7.1",
        "the copy announces its session under the boot count of the last session of the device, or under the next one",
        &format!("{count:?}: boot count of the copy {boot_count}, of the last session {last_count}"),
        boot_count == last_count.saturating_add(u32::from(count == Count::OfTheFailedWrite)),
    )?;
    let mark = world.mark();
    let given = world.inject(Participant::Device(device), &heard.from_address, heard.bytes)?.status;
    settle_network(&mut world, test)?;
    let (mut has_stopped, at_once) = is_stopped(&mut world, device)?;
    let mut later = String::from("not started again");
    if !has_stopped {
        let started = world.start_session(device)?.status;
        settle_network(&mut world, test)?;
        let (stopped, seen) = is_stopped(&mut world, device)?;
        has_stopped = stopped;
        later = format!("cpb_core_start_session {started:?}, {seen}");
    }
    let announced = boot_counts_since(&world, device, mark, &lengths);
    let claim = required(
        test,
        &["F-018"],
        "format 7.3; goals, goal 8",
        "a group member whose last session ended and whose write of its next boot count failed is given an \
         announcement under its own key of a session that is not its own, with the boot count of its last session or \
         with the next one: it holds the evidence and stops with CPB_STOP_OWN_KEY_COPIED, at the latest with the \
         session its application starts; a boot count above its own it announces first",
    );
    let observed = format!(
        "{ended_by:?}, {count:?}: boot count of the last session {last_count}, of the copy {boot_count}; given its \
         announcement {given:?}: {at_once}; then {later}; boot counts announced {announced:?}"
    );
    let has_raised = count == Count::OfTheLastSession || announced.contains(&boot_count);
    if record(&world, claim, &observed, has_stopped && has_raised)? == Outcome::Failed {
        return Ok(Some(observed));
    }
    stays_stopped(&mut world, test, device, cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED)?;
    Ok(None)
}

/// The announcement of the last session of a group member comes back to it from the network, while it has no session
/// and again in its next one: it is its own, and no copy's. It discards it both times and goes on.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_announcement_of_its_own_ended_session_stops_no_device() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/copies_under_one_boot_count.rs::an_announcement_of_its_own_ended_session_stops_no_device";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for (suite, ended_by) in suites.into_iter().flat_map(|suite| ENDS.map(|ended_by| (suite, ended_by))) {
        let scene = member_without_a_session(TEST, suite, ended_by, Count::OfTheLastSession)?;
        let Scene { mut world, device, copy, last, .. } = scene;
        world.devices.get_mut(copy).ok_or("no such device")?.power_off();
        for has_a_session in [false, true] {
            if has_a_session {
                let call = world.start_session(device)?;
                step_ok(&world, TEST, "api.md 3.1, 5.2", call)?;
                settle_network(&mut world, TEST)?;
            }
            let expected = "a device that is given the announcement of its own last session, which has ended, \
                            discards it and does not stop";
            let claim = discard_claim(TEST, &[], "format 7.3", expected);
            let is_discarded = discards(&mut world, claim, device, ANYONE_ADDRESS, last.clone())?;
            let role = state_of(&mut world, device)?.role;
            if !is_discarded || role != cpb_role::CPB_ROLE_MEMBER {
                failed.push(format!(
                    "{suite:?}, {ended_by:?}, in a session {has_a_session}: discarded {is_discarded}, role {role:?}"
                ));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// How often `device` was asked to sign a session announcement since `mark`.
fn announcements_to_sign(world: &World, device: usize, mark: usize) -> usize {
    let entries = world.history.iter().skip(mark).filter(|entry| entry.participant == Participant::Device(device));
    let is_asked = |happening: &Happening| matches!(happening, Happening::SignatureRequest { message_kind, .. } if *message_kind == SESSION_ANNOUNCEMENT);
    entries.filter(|entry| is_asked(&entry.happening)).count()
}

/// What became of the signature of the session announcement of the device before it hears the copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Signature {
    /// The device was bootstrapped and is not admitted: it asked for none.
    NotAskedFor,
    /// The group owner admitted the device: it asked for it, and the key has not signed yet.
    Waits,
    /// The same, and the key signed: the device announced its session to all.
    Given,
}

const SIGNATURES: [Signature; 3] = [Signature::NotAskedFor, Signature::Waits, Signature::Given];

/// A device whose key is held outside the library was bootstrapped and holds its group. In this session its key has
/// signed no session announcement, or the signature waits, or the device announced its session already. It is given an
/// announcement under its own key with the boot count of its session and another session public key. With the signature
/// of its own announcement it holds the evidence and stops, its own key copied.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_copy_under_the_boot_count_of_a_bootstrapped_device_stops_it() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/copies_under_one_boot_count.rs::a_copy_under_the_boot_count_of_a_bootstrapped_device_stops_it";
    let mut failed = Vec::new();
    for suite in captured::supported_suites(TEST, &mut failed) {
        for signature in SIGNATURES {
            if let Some(observed) = heard_after_bootstrapping(TEST, suite, signature)? {
                failed.push(format!("{suite:?}: {observed}"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// One run of `a_copy_under_the_boot_count_of_a_bootstrapped_device_stops_it`; gives what was observed if it is not as
/// it says.
fn heard_after_bootstrapping(
    test: &str,
    suite: cpb_cipher_suite,
    signature: Signature,
) -> Result<Option<String>, Failure> {
    let lengths = suite_lengths(suite).ok_or("the library gives no lengths of a suite it supports")?;
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let mut group = hosted_group(&mut world, test, suite)?;
    let (device, holder) = device_with_held_key(&mut world, test, &captured, "held key device", suite)?;
    let from_the_session = world.mark();
    bootstrap_with_host_code(&mut world, test, &group, device, b"held key device")?;
    if signature == Signature::Waits {
        captured.sign_all_but(&mut world, SESSION_ANNOUNCEMENT);
    }
    if signature != Signature::NotAskedFor {
        approve_held_devices(&mut world, test, &mut group)?;
    }
    let asked = announcements_to_sign(&world, device, from_the_session);
    let sent = boot_counts_since(&world, device, from_the_session, &lengths).len();
    step(
        &world,
        test,
        "api.md 5.4",
        "the device asks for the signature of its session announcement once it is a group member, and sends it signed",
        &format!("{signature:?}: asked for {asked}, sent {sent}"),
        (asked > 0) == (signature != Signature::NotAskedFor) && (sent > 0) == (signature == Signature::Given),
    )?;
    let copied = announced_by_a_second_holder(&mut world, &captured, (&group, device), &holder)?;
    let boot_count = state_of(&mut world, device)?.boot_count;
    let given = world.inject(Participant::Device(device), ANYONE_ADDRESS, copied)?.status;
    let signed = captured.sign_held(&mut world)?;
    settle_network(&mut world, test)?;
    let (has_stopped, seen) = is_stopped(&mut world, device)?;
    let asked = announcements_to_sign(&world, device, from_the_session);
    let announced = boot_counts_since(&world, device, from_the_session, &lengths);
    let claim = required(
        test,
        &[],
        "format 7.3; goals, goal 8; api.md 5.4",
        "a bootstrapped device with an external key is given an announcement under its own key with its boot count and \
         another session public key: it asks for the signature of its own session announcement, if it has not in this \
         session, and with the signature holds the evidence and stops with CPB_STOP_OWN_KEY_COPIED",
    );
    let observed = format!(
        "{signature:?}: boot count {boot_count}; given the announcement of the copy {given:?}, {signed} signatures \
         given after it; in this session it asked for {asked} signatures of a session announcement and announced the \
         boot counts {announced:?}; {seen}"
    );
    if record(&world, claim, &observed, has_stopped && asked > 0)? == Outcome::Failed {
        return Ok(Some(observed));
    }
    stays_stopped(&mut world, test, device, cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED)?;
    Ok(None)
}

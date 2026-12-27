// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The rows of format Appendix C.3 whose input is copied key evidence, a `KeyNotInGroup`, an
//! `AnnouncementWithState` or a `HostLine`: a copied key is passed to the host and revoked, a device
//! whose own key is shown copied stops, and a removed group member learns its removal from the host
//! in the two steps of format 7.6; a `HostLine` that is not later, names the receiver as host, or
//! fails a check changes nothing.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{remove_member, start_from_older_records};
use cpb_conformance::group::{
    Group, Member, admit_held_devices, begin_member_sessions, bootstrap_with_host_code, event_kinds,
    group_with_members, hosted_group, hosted_group_with, new_device, new_device_with, settle_network, state_of,
    step_ok,
};
use cpb_conformance::manage::close_group;
use cpb_conformance::observe::{
    holds_record, reported_kind, require_suites, required, sent_by_device, sent_kinds, supported_suites,
};
use cpb_conformance::states::{
    DeviceState, discard_claim, discards, discards_naming, expect_state, message_kind, reach, seen_of_kind, snapshot,
    stays_stopped, stop_reasons,
};
use cpb_conformance::{Failure, check, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::world::Happening;
use cpb_simulator::{DeviceConfig, Envelope, Participant, World};
use cpb_sys::{
    cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role, cpb_status,
    cpb_stop_reason,
};

/// The seed of every run in this file.
const SEED: u64 = 0x4556_4944_454E_4345;

/// The group members of the group whose host is copied.
const TWO_MEMBERS: usize = 2;
/// The room for copied keys of others the host has: the default of the simulator, and none.
const COPIED_KEY_TABLES: [u32; 2] = [cpb_simulator::device::DEFAULT_MAX_COPIED_KEYS, NO_ROOM_FOR_COPIED_KEYS];
/// No room for a copied key of another device (format 7.3; api.md 3.1, `max_copied_keys`).
const NO_ROOM_FOR_COPIED_KEYS: u32 = 0;
/// The bit flipped in the last byte of copied key evidence, which is part of a signature (format 7.3).
const SIGNATURE_BIT: u8 = 1;
const COPIED_KEY_EVIDENCE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_COPIED_KEY_EVIDENCE;
const KEY_NOT_IN_GROUP: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP;
const ANNOUNCEMENT_WITH_STATE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_STATE;
const ANNOUNCEMENT_WITH_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE;
const HOST_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_HOST_LINE;

/// Gives `device` every message in flight now that `from` sent, in order, and holds back the rest.
fn hand_over(world: &mut World, from: usize, device: usize) -> Result<(), Failure> {
    for envelope in world.take_in_flight() {
        if envelope.from == Participant::Device(from) {
            let _ = world.inject(Participant::Device(device), &envelope.from_address, envelope.bytes)?;
        }
    }
    Ok(())
}

/// A group member starts again from an older copy of its records: the members and the host that
/// hold its session hold evidence that its key is copied; the member reports it and keeps the key
/// reference, the host keeps the evidence and revokes the line; given the evidence about its own
/// key, the copy stops, whatever room it has for copied keys of others: the default and none; a device of another group discards the evidence unchecked.
///
/// Requirement: T-022
/// Requirement: T-023
/// Requirement: R-024
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_copied_key_is_passed_to_the_host_and_stops_the_copy() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/evidence_and_removal.rs::a_copied_key_is_passed_to_the_host_and_stops_the_copy";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for (suite, max_copied_keys) in suites.into_iter().flat_map(|suite| COPIED_KEY_TABLES.map(|keys| (suite, keys))) {
        let mut world = World::new(SEED);
        let stranger = group_with_members(&mut world, TEST, suite, 1)?;
        let stranger = stranger.members.first().cloned().ok_or("the other group has no member")?;
        let mut group = hosted_group(&mut world, TEST, suite)?;
        for (name, room) in [("witness", cpb_simulator::device::DEFAULT_MAX_COPIED_KEYS), ("copied", max_copied_keys)] {
            let mut config = DeviceConfig::new(suite);
            config.limits.max_copied_keys = room;
            let device = new_device_with(&mut world, TEST, name, config)?;
            bootstrap_with_host_code(&mut world, TEST, &group, device, name.as_bytes())?;
        }
        admit_held_devices(&mut world, TEST, &mut group)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let (Some(witness), Some(copied)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        let mark = world.mark();
        start_from_older_records(&mut world, TEST, copied.device)?;
        passed_to_the_host(&mut world, TEST, &group, &witness, &copied, mark)?;
        let evidence = sent_by_device(&world, witness.device, COPIED_KEY_EVIDENCE)
            .pop()
            .ok_or("the group member sent no copied key evidence")?;
        let claim = discard_claim(
            TEST,
            &["T-022"],
            "format C.3, 7.3",
            "a group member of another group discards copied key evidence about a device whose session it does not \
             hold, without checking it",
        );
        if !discards(&mut world, claim, stranger.device, &evidence.from_address, evidence.bytes.clone())? {
            return Err(Failure::from(format!("{TEST}: T-022 another group's member took the evidence")));
        }
        let mark = world.mark();
        let _ = world.inject(Participant::Device(copied.device), &evidence.from_address, evidence.bytes)?;
        let after = state_of(&mut world, copied.device)?;
        check(
            &world,
            required(
                TEST,
                &["T-022"],
                "format C.3, 7.3",
                "a group member given valid evidence that its own key is copied holds it, reports CPB_EVENT_STOPPED \
                 and stops with CPB_STOP_OWN_KEY_COPIED, also with room for no copied key of others \
                 (max_copied_keys 0)",
            ),
            &format!(
                "max_copied_keys {max_copied_keys}; events: {}; role {:?}, stop reason {:?}",
                event_kinds(&world, Participant::Device(copied.device), mark),
                after.role,
                after.stop_reason
            ),
            after.role == cpb_role::CPB_ROLE_STOPPED
                && after.stop_reason == cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED
                && stop_reasons(&world, copied.device, mark) == [cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED.0],
        )?;
        stays_stopped(&mut world, TEST, copied.device, cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED)?;
    }
    Ok(())
}

/// A group member holds evidence that the key of another group member is copied; the copy begins a
/// new session, and the group member discards its announcement: it keeps that key as copied.
///
/// Requirement: R-039
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_announcement_of_a_copied_key_is_discarded() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/evidence_and_removal.rs::an_announcement_of_a_copied_key_is_discarded";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 2)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let (Some(witness), Some(copied)) = (group.members.first().cloned(), group.members.get(1).cloned()) else {
            return Err(Failure::from("the group has fewer than two group members"));
        };
        let mark = world.mark();
        start_from_older_records(&mut world, TEST, copied.device)?;
        passed_to_the_host(&mut world, TEST, &group, &witness, &copied, mark)?;
        let _ = world.take_in_flight();
        let mark = world.mark();
        let call = world.start_session(copied.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        let announcement = world
            .sent_since(Participant::Device(copied.device), mark)
            .into_iter()
            .rfind(|envelope| message_kind(&envelope.bytes) == Some(ANNOUNCEMENT_WITH_LINE))
            .cloned()
            .ok_or("the copy announced no new session with its line")?;
        let _ = world.take_in_flight();
        let claim = discard_claim(
            TEST,
            &["R-039"],
            "format 7.5, 7.3; api.md A.5",
            "a group member that keeps a key as copied discards a later announcement of that key: \
             CPB_STATUS_DISCARDED, the log names CPB_CHECK_COPIED_KEY, nothing sent, stored or reported",
        );
        let check = cpb_check::CPB_CHECK_COPIED_KEY;
        let (from, bytes) = (&announcement.from_address, announcement.bytes);
        if !discards_naming(&mut world, claim, witness.device, from, bytes, check)? {
            return Err(Failure::from(format!("{TEST}: R-039 a member took an announcement of a copied key")));
        }
    }
    Ok(())
}

/// The status of the first message given to `device` since `mark` after which it reported an
/// event of `kind`, with the status and check of each log record that followed that message.
fn delivery_reporting(
    world: &World,
    device: usize,
    mark: usize,
    kind: cpb_event_kind,
) -> Option<(cpb_status, Vec<(cpb_status, cpb_check)>)> {
    let mut current: Option<(cpb_status, Vec<(cpb_status, cpb_check)>)> = None;
    let mut found = false;
    for entry in world.history.iter().skip(mark).filter(|entry| entry.participant == Participant::Device(device)) {
        match &entry.happening {
            Happening::Delivered { .. } if found => return current,
            Happening::Delivered { call, .. } => current = Some((call.status, Vec::new())),
            Happening::Log(log) => {
                if let Some((_, logs)) = current.as_mut() {
                    logs.push((log.status, log.check));
                }
            }
            Happening::Event(event) if event.kind == kind && current.is_some() => found = true,
            _ => {}
        }
    }
    current.filter(|_| found)
}

fn passed_to_the_host(
    world: &mut World,
    test: &str,
    group: &Group,
    witness: &Member,
    copied: &Member,
    mark: usize,
) -> Result<(), Failure> {
    let host = group.host.device;
    let taken = delivery_reporting(world, witness.device, mark, cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE);
    check(
        world,
        required(
            test,
            &["T-022"],
            "format 7.3; api.md 4.1, 9.2, A.5",
            "the group member takes the message it composes the copied key evidence from: cpb_core_receive returns \
             CPB_STATUS_OK, and no log record of that message reports a discard or names CPB_CHECK_COPIED_KEY",
        ),
        &format!("{taken:?}"),
        taken.as_ref().is_some_and(|(status, logs)| {
            *status == cpb_status::CPB_STATUS_OK
                && logs.iter().all(|(status, check)| {
                    *status != cpb_status::CPB_STATUS_DISCARDED && *check != cpb_check::CPB_CHECK_COPIED_KEY
                })
        }),
    )?;
    let reported = reported_kind(world, witness.device, mark, cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE);
    let reference = holds_record(world, witness.device, cpb_record_kind::CPB_RECORD_COPIED_KEY_REFERENCE);
    let sent = sent_kinds(world, witness.device, mark);
    check(
        world,
        required(
            test,
            &["T-022"],
            "format C.3, 7.3",
            "a group member that holds the session of a device whose key shows as copied reports \
             CPB_EVENT_COPIED_KEY_EVIDENCE, sends the evidence to the host and keeps the key reference as \
             CPB_RECORD_COPIED_KEY_REFERENCE",
        ),
        &format!(
            "events: {}; sent {sent:?}; key reference kept: {reference}",
            event_kinds(world, Participant::Device(witness.device), mark)
        ),
        reported && reference && sent.contains(&COPIED_KEY_EVIDENCE),
    )?;
    let kept = holds_record(world, host, cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE);
    let revoked = reported_kind(world, witness.device, mark, cpb_event_kind::CPB_EVENT_KEY_REVOCATION_CHANGED);
    let peer = world.devices.get_mut(witness.device).ok_or("no such device")?.peer_named(&copied.reference)?;
    check(
        world,
        required(
            test,
            &["T-023"],
            "format C.3, 6.7, 9.14; api.md 5.3",
            "the host keeps valid evidence about the key of a line in nonvolatile memory and revokes the line in the \
             group state certificates it makes: the group member reports CPB_EVENT_KEY_REVOCATION_CHANGED and \
             cpb_core_get_peer gives that device with key_revoked and key_copied",
        ),
        &format!(
            "host keeps the evidence: {kept}; key_revoked and key_copied in cpb_core_get_peer {:?}; member events: {}",
            peer.map(|peer| (peer.key_revoked, peer.key_copied)),
            event_kinds(world, Participant::Device(witness.device), mark)
        ),
        kept && revoked && peer.is_some_and(|peer| peer.key_revoked && peer.key_copied),
    )
}

/// The host starts again from an older copy of its records; the group members hold the evidence and
/// pass it to the host, which stops, its own key copied, whatever room it has for copied keys of
/// others: the default and none.
///
/// Requirement: T-023
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_shown_its_own_key_copied_stops() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/evidence_and_removal.rs::a_host_shown_its_own_key_copied_stops";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for (suite, max_copied_keys) in suites.into_iter().flat_map(|suite| COPIED_KEY_TABLES.map(|keys| (suite, keys))) {
        let mut world = World::new(SEED);
        let mut config = DeviceConfig::new(suite);
        config.limits.max_copied_keys = max_copied_keys;
        let mut group = hosted_group_with(&mut world, TEST, config)?;
        for number in 1..=TWO_MEMBERS {
            let name = format!("member {number}");
            let device = new_device(&mut world, TEST, &name, suite)?;
            bootstrap_with_host_code(&mut world, TEST, &group, device, name.as_bytes())?;
        }
        admit_held_devices(&mut world, TEST, &mut group)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let mark = world.mark();
        start_from_older_records(&mut world, TEST, group.host.device)?;
        let after = state_of(&mut world, group.host.device)?;
        let reasons = stop_reasons(&world, group.host.device, mark);
        check(
            &world,
            required(
                TEST,
                &["T-023"],
                "format C.3, 6.7, 7.3; api.md 3.3, A.2",
                "a host given valid evidence that its own key is copied stops with CPB_STOP_OWN_KEY_COPIED and \
                 reports one CPB_EVENT_STOPPED with that reason, also with room for no copied key of others \
                 (max_copied_keys 0)",
            ),
            &format!(
                "max_copied_keys {max_copied_keys}; host events: {}, reasons {reasons:?}; role {:?}, stop reason {:?}",
                event_kinds(&world, Participant::Device(group.host.device), mark),
                after.role,
                after.stop_reason
            ),
            after.role == cpb_role::CPB_ROLE_STOPPED
                && after.stop_reason == cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED
                && reasons == [cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED.0],
        )?;
        stays_stopped(&mut world, TEST, group.host.device, cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED)?;
    }
    Ok(())
}

/// The host of a closed group is given the two announcements with which it once started again from an older copy
/// of its records: valid copied key evidence about its own key. It holds the evidence, reports
/// `CPB_EVENT_STOPPED` with `CPB_STOP_OWN_KEY_COPIED` and stops, also after a restart. The same evidence with a
/// byte changed it discards and goes on.
///
/// Requirement: T-139
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_after_the_closure_shown_its_own_key_copied_stops() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/evidence_and_removal.rs::a_host_after_the_closure_shown_its_own_key_copied_stops";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        // The same seed gives the same devices, so the evidence of the one run is about the host of the other.
        let mut copied = World::new(SEED);
        let twin = group_with_members(&mut copied, TEST, suite, TWO_MEMBERS)?;
        start_from_older_records(&mut copied, TEST, twin.host.device)?;
        let evidence = seen_of_kind(&copied, COPIED_KEY_EVIDENCE)
            .into_iter()
            .next()
            .ok_or("no group member sent the copied key evidence to the host")?;
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, TWO_MEMBERS)?;
        let host = group.host.device;
        if group.host.reference != twin.host.reference {
            return Err(Failure::from("two runs of one seed gave the host two device keys"));
        }
        close_group(&mut world, TEST, &group)?;
        expect_state(&mut world, TEST, host, DeviceState::HostAfterClosure)?;
        let mut changed = evidence.bytes.clone();
        if let Some(last) = changed.last_mut() {
            *last ^= SIGNATURE_BIT;
        }
        let claim = discard_claim(
            TEST,
            &["T-139"],
            "format C.3, 6.6, 7.3",
            "a host after the group closure discards copied key evidence about its own key that does not verify: \
             CPB_STATUS_DISCARDED, nothing sent, stored or reported",
        );
        if !discards(&mut world, claim, host, &evidence.from_address, changed)? {
            failed.push(format!("{suite:?}: changed evidence was not discarded, or something changed"));
        }
        let mark = world.mark();
        let call = world.inject(Participant::Device(host), &evidence.from_address, evidence.bytes)?;
        settle_network(&mut world, TEST)?;
        let after = state_of(&mut world, host)?;
        let reasons = stop_reasons(&world, host, mark);
        let claim = required(
            TEST,
            &["T-139"],
            "format C.3, 6.6, 7.3; api.md 3.3, 7.1, A.2",
            "a host after the group closure that is given valid evidence that its own key is copied stops with \
             CPB_STOP_OWN_KEY_COPIED and reports one CPB_EVENT_STOPPED with that reason",
        );
        let observed = format!(
            "{suite:?}: {} returned {:?}; events: {}, reasons {reasons:?}; role {:?}, stop reason {:?}",
            call.function,
            call.status,
            event_kinds(&world, Participant::Device(host), mark),
            after.role,
            after.stop_reason
        );
        let held = after.role == cpb_role::CPB_ROLE_STOPPED
            && after.stop_reason == cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED
            && reasons == [cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED.0];
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
            continue;
        }
        stays_stopped(&mut world, TEST, host, cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED)?;
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member that missed the group state that removes it, and the host of that group state,
/// after the member begins a session: the host's `KeyNotInGroup`, delivered twice, the member's one
/// `AnnouncementWithState`, the host's one `HostLine` with the proof of absence.
struct RemovalNotice {
    world: World,
    group: Group,
    removed: Member,
    /// A device bootstrapped before the removal and never admitted.
    bootstrapped: usize,
    /// The `KeyNotInGroup` the host sent the removed member.
    key_not_in_group: Envelope,
}

fn removed_member_announces(test: &str, suite: cpb_cipher_suite) -> Result<RemovalNotice, Failure> {
    let mut world = World::new(SEED);
    let mut group = group_with_members(&mut world, test, suite, 2)?;
    let removed = group.members.first().cloned().ok_or("the group has no member")?;
    let bootstrapped = new_device(&mut world, test, "bootstrapped device", suite)?;
    bootstrap_with_host_code(&mut world, test, &group, bootstrapped, b"bootstrapped device")?;
    world.isolated.push(Participant::Device(removed.device));
    remove_member(&mut world, test, &mut group, &removed)?;
    world.isolated.retain(|participant| *participant != Participant::Device(removed.device));
    let call = world.start_session(removed.device)?;
    step_ok(&world, test, "api.md 3.1", call)?;
    hand_over(&mut world, removed.device, group.host.device)?;
    let key_not_in_group = world
        .take_in_flight()
        .into_iter()
        .find(|envelope| {
            envelope.from == Participant::Device(group.host.device)
                && envelope.bytes.get(2).copied() == u8::try_from(KEY_NOT_IN_GROUP.0).ok()
        })
        .ok_or("the host answered the removed member's announcement with no KeyNotInGroup")?;
    Ok(RemovalNotice { world, group, removed, bootstrapped, key_not_in_group })
}

/// A removed group member begins a session; the host answers with a `KeyNotInGroup`, the member with
/// one `AnnouncementWithState` in that session, the host with one `HostLine` with the proof of absence,
/// and the member stops as removed. A group member whose key and session the `KeyNotInGroup` does not
/// name discards it.
///
/// Requirement: T-026
/// Requirement: T-030
/// Requirement: T-033
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_removed_member_learns_its_removal_from_the_host() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/evidence_and_removal.rs::a_removed_member_learns_its_removal_from_the_host";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let RemovalNotice { mut world, group, removed, key_not_in_group, .. } = removed_member_announces(TEST, suite)?;
        let other = group.members.first().cloned().ok_or("the group has no member")?;
        let claim = discard_claim(
            TEST,
            &["T-030"],
            "format C.3, 7.6",
            "a group member discards a KeyNotInGroup that does not name its key and current session",
        );
        if !discards(&mut world, claim, other.device, &key_not_in_group.from_address, key_not_in_group.bytes.clone())? {
            return Err(Failure::from(format!("{TEST}: T-030 a KeyNotInGroup for another key was taken")));
        }
        let mut answers = Vec::new();
        for _ in 0..2 {
            let mark = world.mark();
            let _ = world.inject(
                Participant::Device(removed.device),
                &key_not_in_group.from_address,
                key_not_in_group.bytes.clone(),
            )?;
            answers.push(
                sent_kinds(&world, removed.device, mark)
                    .iter()
                    .filter(|kind| **kind == ANNOUNCEMENT_WITH_STATE)
                    .count(),
            );
        }
        check(
            &world,
            required(
                TEST,
                &["T-030"],
                "format C.3, 7.6",
                "a group member answers a KeyNotInGroup that names its key and current session with one \
                 AnnouncementWithState, and at most once in the session",
            ),
            &format!("AnnouncementWithState sent for each delivery: {answers:?}"),
            answers == [1, 0],
        )?;
        host_answers_with_the_removal(&mut world, TEST, &group, &removed)?;
    }
    Ok(())
}

fn host_answers_with_the_removal(
    world: &mut World,
    test: &str,
    group: &Group,
    removed: &Member,
) -> Result<(), Failure> {
    let host = group.host.device;
    let with_state = sent_by_device(world, removed.device, ANNOUNCEMENT_WITH_STATE)
        .pop()
        .ok_or("the removed member sent no AnnouncementWithState")?;
    world.take_in_flight();
    let mut answers = Vec::new();
    for _ in 0..2 {
        let mark = world.mark();
        let _ = world.inject(Participant::Device(host), &with_state.from_address, with_state.bytes.clone())?;
        answers.push(sent_kinds(world, host, mark).iter().filter(|kind| **kind == HOST_LINE).count());
    }
    check(
        world,
        required(
            test,
            &["T-033"],
            "format C.3, 7.6",
            "the host answers an AnnouncementWithState that passes the checks of step 3 with one HostLine, and the \
             same session of the key in the same session of its own not again",
        ),
        &format!("HostLine sent for each delivery: {answers:?}"),
        answers == [1, 0],
    )?;
    let mark = world.mark();
    hand_over(world, host, removed.device)?;
    let after = state_of(world, removed.device)?;
    let kept = holds_record(world, removed.device, cpb_record_kind::CPB_RECORD_REMOVED);
    check(
        world,
        required(
            test,
            &["T-026"],
            "format C.3, 7.4, 7.6",
            "a group member given the HostLine whose own_absence shows its key absent keeps CPB_RECORD_REMOVED, \
             reports CPB_EVENT_STOPPED and stops with CPB_STOP_REMOVED",
        ),
        &format!(
            "events: {}; record kept: {kept}; role {:?}, stop reason {:?}",
            event_kinds(world, Participant::Device(removed.device), mark),
            after.role,
            after.stop_reason
        ),
        kept && after.role == cpb_role::CPB_ROLE_STOPPED
            && after.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED
            && stop_reasons(world, removed.device, mark) == [cpb_stop_reason::CPB_STOP_REMOVED.0],
    )?;
    stays_stopped(world, test, removed.device, cpb_stop_reason::CPB_STOP_REMOVED)
}

/// Gives `device` the `HostLine` and records whether it changed nothing: nothing sent, stored or
/// reported, snapshot and records unchanged, whatever status it gave.
fn changes_nothing(
    world: &mut World,
    test: &str,
    row: &str,
    device: usize,
    host_line: &Envelope,
    expected: &str,
) -> Result<(), Failure> {
    let before = snapshot(world, device)?;
    let mark = world.mark();
    let call = world.inject(Participant::Device(device), &host_line.from_address, host_line.bytes.clone())?;
    let after = snapshot(world, device)?;
    let sent = sent_kinds(world, device, mark);
    let quiet = sent.is_empty() && world.events_since(Participant::Device(device), mark).is_empty();
    check(
        world,
        required(test, &[row], "format C.3, 7.4", expected),
        &format!(
            "{:?}; sent {sent:?}; events: {}; snapshot and records unchanged: {}",
            call.status,
            event_kinds(world, Participant::Device(device), mark),
            before == after
        ),
        quiet && before == after,
    )
}

/// The `HostLine` of a removal reaches devices it is not for: the host whose group state it carries,
/// which discards a `HostLine` that names it as host; a group member that holds that group state
/// already, for which it changes nothing; a bootstrapped device whose key it does not prove absent;
/// and a host without a group state, which takes nothing from the network.
///
/// Requirement: T-025
/// Requirement: T-026
/// Requirement: T-027
/// Requirement: T-115
/// Requirement: R-031
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_lines_not_for_the_receiver_change_nothing() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/evidence_and_removal.rs::host_lines_not_for_the_receiver_change_nothing";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let RemovalNotice { mut world, group, removed, bootstrapped, key_not_in_group } =
            removed_member_announces(TEST, suite)?;
        let _ = world.inject(
            Participant::Device(removed.device),
            &key_not_in_group.from_address,
            key_not_in_group.bytes,
        )?;
        let with_state = sent_by_device(&world, removed.device, ANNOUNCEMENT_WITH_STATE)
            .pop()
            .ok_or("the removed member sent no AnnouncementWithState")?;
        world.take_in_flight();
        let _ = world.inject(Participant::Device(group.host.device), &with_state.from_address, with_state.bytes)?;
        let host_line =
            sent_by_device(&world, group.host.device, HOST_LINE).pop().ok_or("the host sent no HostLine")?;
        world.take_in_flight();
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        changes_nothing(
            &mut world,
            TEST,
            "T-026",
            member.device,
            &host_line,
            "a group member given a HostLine whose group state is not later than its own changes nothing",
        )?;
        let claim = discard_claim(
            TEST,
            &["T-027"],
            "format C.3, 7.4",
            "the host discards a HostLine whose group state names it as host",
        );
        if !discards(&mut world, claim, group.host.device, &host_line.from_address, host_line.bytes.clone())? {
            return Err(Failure::from(format!("{TEST}: T-027 the host took a HostLine that names it as host")));
        }
        let claim = discard_claim(
            TEST,
            &["T-025", "R-031"],
            "format C.3, 7.4",
            "a bootstrapped device discards a later HostLine whose own_line does not name it and whose own_absence \
             proves another key absent: it fails a check",
        );
        if !discards(&mut world, claim, bootstrapped, &host_line.from_address, host_line.bytes.clone())? {
            return Err(Failure::from(format!("{TEST}: T-025 a bootstrapped device took a HostLine not for it")));
        }
        let creator = reach(&mut world, TEST, DeviceState::HostWithoutGroupState, suite)?;
        let claim = discard_claim(
            TEST,
            &["T-115"],
            "format C.3, 11.2",
            "a host without a group state discards a HostLine: it takes nothing from the network",
        );
        if !discards(&mut world, claim, creator.device, &host_line.from_address, host_line.bytes)? {
            return Err(Failure::from(format!("{TEST}: T-115 a host without a group state took a HostLine")));
        }
    }
    Ok(())
}

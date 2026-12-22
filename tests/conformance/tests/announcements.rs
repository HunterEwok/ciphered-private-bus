// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The rows of format Appendix C.3 whose input is a session announcement: a device takes the
//! announcement of a session it may hold and answers it, sends back the newer announcement it
//! holds for an older one, discards an announcement of a device it has no line of, and stops when
//! an announcement signed with its own key shows a higher boot count than its own: a copy of the
//! device runs (format 7.1 to 7.6).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{
    Group, begin_member_sessions, event_kinds, group_with_members, hosted_group, settle_network, state_of, step_ok,
};
use cpb_conformance::observe::{
    AnnouncedSession, announced_session, held_announcements, require_suites, required, sent_by_device, sent_kinds,
    session_announcement, suite_lengths, supported_suites,
};
use cpb_conformance::states::{DeviceState, Subject, discard_claim, discards, reach, sends_back};
use cpb_conformance::{Failure, check, fail_if_any, record};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::results::Outcome;
use cpb_simulator::{Envelope, Participant, Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_role, cpb_stop_reason, cpb_suite_lengths};

use DeviceState::{
    Bootstrapped, FirstHostWithoutGroupState, Host, HostAfterClosure, HostWithoutCertificate, Member,
    MemberWithoutCertificate,
};

/// The seed of every run in this file.
const SEED: u64 = 0x414E_4E4F_554E_4345;

const SESSION_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT;
const ADDRESSED_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT;
const ANNOUNCEMENT_WITH_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE;
const KEY_NOT_IN_GROUP: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP;
/// The address a message of anyone on the network comes from.
const ANYONE_ADDRESS: &[u8] = b"anyone";
const PACKET: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_PACKET;

/// The states whose rows stop the device at an announcement of a copy of its own key.
const ANNOUNCING_STATES: [DeviceState; 7] = [
    FirstHostWithoutGroupState,
    Bootstrapped,
    MemberWithoutCertificate,
    Member,
    HostWithoutCertificate,
    Host,
    HostAfterClosure,
];

/// The row of C.3 for a session announcement in a state.
const fn announcement_row(state: DeviceState) -> &'static str {
    match state {
        FirstHostWithoutGroupState => "T-011",
        Bootstrapped => "T-012",
        MemberWithoutCertificate | Member => "T-013",
        HostWithoutCertificate => "T-017",
        HostAfterClosure => "T-020",
        _ => "T-018",
    }
}

/// Starts a second device from a copy of the records of `device`, as a thief who copied its
/// memory would (format 7.3, 12): it holds the same device key and begins a session with a boot
/// count one above the one it copied. Gives its position and that boot count.
fn start_copy(world: &mut World, test: &str, device: usize) -> Result<(usize, u32), Failure> {
    let holder = world.devices.get(device).ok_or("no such device")?;
    let config = holder.config.clone();
    let records = holder.store.clone();
    let copy = world.add_device("copy of a device", config);
    world.restore_records(copy, &records)?;
    let call = world.start_device(copy, Start::default())?;
    step_ok(world, test, "api.md 3.1", call)?;
    let boot_count = state_of(world, copy)?.boot_count;
    Ok((copy, boot_count))
}

/// An announcement anyone on the network can make of one a device sent: the same bytes, with a boot
/// count `BOOT_COUNT_RAISE` higher, which the signature does not cover.
const BOOT_COUNT_RAISE: u32 = 1;

/// Anyone sends a device its own last session announcement with a higher boot count and the signature
/// it had: the signature does not verify, so the device discards it, keeps its boot count and does not
/// stop, whichever state it is in that announces a session to all (format 7.3).
///
/// Requirement: F-018
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_raised_boot_count_without_a_signature_stops_no_device() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/announcements.rs::a_raised_boot_count_without_a_signature_stops_no_device";
    let mut failed = Vec::new();
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let lengths = suite_lengths(suite).ok_or("the library gives no lengths of a suite it supports")?;
        for state in ANNOUNCING_STATES.into_iter().filter(|state| *state != Bootstrapped) {
            let mut world = World::new(SEED);
            let subject = reach(&mut world, TEST, state, suite)?;
            let device = subject.device;
            let own = world
                .seen
                .iter()
                .rev()
                .filter(|envelope| envelope.from == Participant::Device(device))
                .find_map(|envelope| session_announcement(&envelope.bytes).map(<[u8]>::to_vec))
                .ok_or("the device announced no session")?;
            let forged = with_boot_count_raised(&own, &lengths, BOOT_COUNT_RAISE)?;
            let before = state_of(&mut world, device)?;
            let expected = format!(
                "in the state {} a device discards an announcement that names its own key and a boot count above its \
                 own under a signature that does not verify: CPB_STATUS_DISCARDED, nothing sent, stored or \
                 reported",
                state.name()
            );
            let claim = discard_claim(TEST, &["F-018"], "format 7.3", &expected);
            let discarded = discards(&mut world, claim, device, ANYONE_ADDRESS, forged)?;
            let after = state_of(&mut world, device)?;
            if !discarded || after.role != before.role || after.boot_count != before.boot_count {
                failed.push(format!(
                    "{suite:?} {}: role {:?}, boot count {} before; role {:?}, boot count {} after",
                    state.name(),
                    before.role,
                    before.boot_count,
                    after.role,
                    after.boot_count
                ));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// `announcement` with its boot count raised by `raise`, everything else as it is.
fn with_boot_count_raised(announcement: &[u8], lengths: &cpb_suite_lengths, raise: u32) -> Result<Vec<u8>, Failure> {
    let session = announced_session(announcement, lengths).ok_or("not a session announcement")?;
    let signature = usize::try_from(lengths.device_signature).map_err(|_| "a signature beyond the platform")?;
    let count = session.boot_count.checked_add(raise).ok_or("the boot count is at its limit")?.to_be_bytes();
    let end = announcement.len().checked_sub(signature).ok_or("an announcement shorter than its signature")?;
    let start = end.checked_sub(count.len()).ok_or("an announcement without a boot count")?;
    let mut raised = announcement.to_vec();
    raised.get_mut(start..end).ok_or("an announcement without a boot count")?.copy_from_slice(&count);
    Ok(raised)
}

fn copy_in_state(
    test: &str,
    suite: cpb_cipher_suite,
    state: DeviceState,
    failed: &mut Vec<String>,
) -> Result<(), Failure> {
    let row = announcement_row(state);
    let mut world = World::new(SEED);
    let subject = reach(&mut world, test, state, suite)?;
    let device = subject.device;
    let mark = world.mark();
    let (copy, copied_boot_count) = start_copy(&mut world, test, device)?;
    settle_network(&mut world, test)?;
    let after = state_of(&mut world, device)?;
    let announced = !sent_kinds(&world, device, mark).is_empty();
    let held = after.role == cpb_role::CPB_ROLE_STOPPED
        && after.stop_reason == cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED
        && after.boot_count == copied_boot_count
        && announced;
    let expected = format!(
        "in the state {} an announcement signed with the device's own key and a boot count above its own makes it \
         raise its boot count to that value, announce a session with it, and stop with CPB_STOP_OWN_KEY_COPIED",
        state.name()
    );
    let observed = format!(
        "role {:?}, stop reason {:?}, boot count {} (the copy announced {copied_boot_count}); sent {:?}; events: {}",
        after.role,
        after.stop_reason,
        after.boot_count,
        sent_kinds(&world, device, mark),
        event_kinds(&world, Participant::Device(device), mark)
    );
    record(&world, required(test, &[row], "format C.3, 7.3, 9.8", &expected), &observed, held)?;
    if !held {
        failed.push(format!("{row} {}: {observed}", state.name()));
    }
    if let Some(observed) = raised_session_is_evidence(&world, test, suite, &subject, copy, mark)? {
        failed.push(format!("{row} {}: {observed}", state.name()));
    }
    Ok(())
}

/// The session the device announced after it raised its boot count, read on the wire: it carries
/// the boot count of the copy and another session public key. Where the device is a group member, its host
/// holds both and takes them as evidence that the device's key is copied
/// (`CPB_EVENT_COPIED_KEY_EVIDENCE` naming it). Gives the observation if not so.
fn raised_session_is_evidence(
    world: &World,
    test: &str,
    suite: cpb_cipher_suite,
    subject: &Subject,
    copy: usize,
    mark: usize,
) -> Result<Option<String>, Failure> {
    let lengths = suite_lengths(suite).ok_or("the library gives no lengths for a suite it supports")?;
    let sessions_of = |participant: usize| -> Vec<AnnouncedSession> {
        world
            .sent_since(Participant::Device(participant), mark)
            .iter()
            .filter_map(|envelope| announced_session(&envelope.bytes, &lengths))
            .collect()
    };
    let copied = sessions_of(copy).into_iter().next().ok_or("the copy announced no session")?;
    let raised = sessions_of(subject.device).into_iter().any(|session| {
        session.device == copied.device
            && session.boot_count == copied.boot_count
            && session.session_key != copied.session_key
    });
    let member = matches!(subject.state, Member | MemberWithoutCertificate);
    let evidence = world.events_since(Participant::Device(subject.group.host.device), mark).iter().any(|event| {
        event.kind == cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE
            && matches!(&event.detail, EventDetail::Device { device, .. } if *device == copied.device)
    });
    let expected = format!(
        "in the state {} the device announces, after it raised its boot count, a session with the boot count of \
         the copy and another session public key{}",
        subject.state.name(),
        if member {
            "; its host takes the two as evidence: CPB_EVENT_COPIED_KEY_EVIDENCE naming the device"
        } else {
            ""
        }
    );
    let observed = format!(
        "raised session on the wire: {raised}; host reported the evidence: {evidence}; host events: {}",
        event_kinds(world, Participant::Device(subject.group.host.device), mark)
    );
    let row = announcement_row(subject.state);
    let held = raised && (evidence || !member);
    Ok((record(world, required(test, &[row], "format 7.3, 9.8", &expected), &observed, held)? == Outcome::Failed)
        .then_some(observed))
}

/// A copy of the device, started from its records, announces a higher boot count with the same
/// key: the device in each state that announces sessions stops, its own key copied.
///
/// Requirement: T-011
/// Requirement: T-012
/// Requirement: T-013
/// Requirement: T-016
/// Requirement: T-017
/// Requirement: T-018
/// Requirement: T-020
/// Requirement: F-018
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_running_copy_of_a_device_stops_it() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/announcements.rs::a_running_copy_of_a_device_stops_it";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        for state in ANNOUNCING_STATES {
            copy_in_state(TEST, suite, state, &mut failed)?;
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The session announcement of the host of another group of `suite`, made while `device` is cut off.
fn foreign_host_announcement(
    world: &mut World,
    test: &str,
    suite: cpb_cipher_suite,
    device: usize,
) -> Result<Envelope, Failure> {
    world.isolated.push(Participant::Device(device));
    let other: Result<Group, Failure> = hosted_group(world, test, suite);
    world.isolated.retain(|participant| *participant != Participant::Device(device));
    let other = other?;
    sent_by_device(world, other.host.device, SESSION_ANNOUNCEMENT)
        .pop()
        .ok_or_else(|| Failure::from("the other group's host announced no session"))
}

/// The device takes a new session of its host and answers it, then sends back the newer
/// announcement it holds when given the host's older one; an announcement of a device it holds no
/// line of it discards.
fn answers_host_in_state(test: &str, suite: cpb_cipher_suite, state: DeviceState) -> Result<(), Failure> {
    let row = announcement_row(state);
    let mut world = World::new(SEED);
    let subject = reach(&mut world, test, state, suite)?;
    let device = subject.device;
    let host = subject.group.host.device;
    let older = sent_by_device(&world, host, SESSION_ANNOUNCEMENT).pop().ok_or("the host announced no session")?;
    let foreign = foreign_host_announcement(&mut world, test, suite, device)?;
    let expected = format!(
        "in the state {} the device discards the session announcement of a device of another group: it holds no \
         line of it",
        state.name()
    );
    let claim = discard_claim(test, std::slice::from_ref(&row), "format C.3, 7.5", &expected);
    if !discards(&mut world, claim, device, &foreign.from_address, foreign.bytes)? {
        return Err(Failure::from(format!("{test}: {row} {} took an announcement of another group", state.name())));
    }
    let answer = if state == Bootstrapped { ADDRESSED_ANNOUNCEMENT } else { ANNOUNCEMENT_WITH_LINE };
    let mark = world.mark();
    let call = world.start_session(host)?;
    step_ok(&world, test, "api.md 3.1", call)?;
    settle_network(&mut world, test)?;
    let sent = sent_kinds(&world, device, mark);
    check(
        &world,
        required(
            test,
            &[row],
            "format C.3, 7.2, 7.5",
            &format!(
                "in the state {} the device takes the new session of its host and answers it with {answer:?}",
                state.name()
            ),
        ),
        &format!("sent {sent:?}"),
        sent.contains(&answer),
    )?;
    let lengths = suite_lengths(suite).ok_or("the library gives no lengths of the suite")?;
    let held = held_announcements(&mut world, host, device, &lengths);
    let expected = format!(
        "in the state {} the device given the host's announcement of a lower boot count sends back the announcement \
         of the host's session it holds, whichever kind it is, in one message, and changes nothing",
        state.name()
    );
    let claim = required(test, std::slice::from_ref(&row), "format C.3, 7.3", &expected);
    if !sends_back(&mut world, claim, device, &older.from_address, older.bytes, &held)? {
        return Err(Failure::from(format!(
            "{test}: {row} {} did not send back the announcement it holds, or did more",
            state.name()
        )));
    }
    Ok(())
}

/// A bootstrapped device and a group member take the new session of their host and answer it, send
/// back the newer announcement for an older one, and discard an announcement of a device of
/// another group.
///
/// Requirement: T-012
/// Requirement: T-013
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn devices_answer_their_host_and_send_back_the_newer_session() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/announcements.rs::devices_answer_their_host_and_send_back_the_newer_session";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        for state in [Bootstrapped, MemberWithoutCertificate, Member] {
            answers_host_in_state(TEST, suite, state)?;
        }
    }
    Ok(())
}

/// A first host without a group state discards a session announcement of another device: it holds
/// no line to check it with.
///
/// Requirement: T-011
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn first_host_discards_announcements_of_other_devices() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/announcements.rs::first_host_discards_announcements_of_other_devices";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let subject = reach(&mut world, TEST, FirstHostWithoutGroupState, suite)?;
        let foreign = foreign_host_announcement(&mut world, TEST, suite, subject.device)?;
        let claim = discard_claim(
            TEST,
            &["T-011"],
            "format C.3, 7.5",
            "a first host without a group state discards the session announcement of another device",
        );
        if !discards(&mut world, claim, subject.device, &foreign.from_address, foreign.bytes)? {
            return Err(Failure::from(format!("{TEST}: T-011 took an announcement of another device")));
        }
    }
    Ok(())
}

/// The host takes a group member's new session and answers it; once the two have exchanged addressed
/// session announcements it sends a certificate packet, and the member is ready. A host without a
/// group state certificate answers the same and sends none.
fn host_answers_in_state(test: &str, suite: cpb_cipher_suite, state: DeviceState) -> Result<(), Failure> {
    let row = announcement_row(state);
    let mut world = World::new(SEED);
    let subject = reach(&mut world, test, state, suite)?;
    let host = subject.device;
    let member = subject.group.members.first().cloned().ok_or("the group has no member")?;
    let mark = world.mark();
    let call = world.start_session(member.device)?;
    step_ok(&world, test, "api.md 3.1", call)?;
    settle_network(&mut world, test)?;
    let sent = sent_kinds(&world, host, mark);
    let ready = state_of(&mut world, member.device)?.ready;
    let certifies = state == Host;
    let held = sent.contains(&ADDRESSED_ANNOUNCEMENT) && sent.contains(&PACKET) == certifies && ready == certifies;
    let expected = format!(
        "in the state {} the host takes a group member's AnnouncementWithLine and answers with an addressed session \
         announcement; {}",
        state.name(),
        if certifies {
            "then it sends a certificate packet and the member is ready"
        } else {
            "it sends no certificate packet and the member is not ready"
        }
    );
    check(
        &world,
        required(test, &[row], "format C.3, 6.7, 7.2, 7.5, 9.6", &expected),
        &format!("host sent {sent:?}; member ready {ready}"),
        held,
    )
}

/// The host answers the new session of a group member and certifies; a host without a group state
/// certificate answers and does not certify.
///
/// Requirement: T-017
/// Requirement: T-018
/// Requirement: T-019
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_answers_the_sessions_of_group_members() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/announcements.rs::host_answers_the_sessions_of_group_members";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        for state in [HostWithoutCertificate, Host] {
            host_answers_in_state(TEST, suite, state)?;
        }
    }
    Ok(())
}

/// The host answers the announcement of a device no line of its group state names with a
/// `KeyNotInGroup`, once for each key in each of its sessions, so once more in its next session; it discards an addressed session
/// announcement addressed to a session it has ended.
///
/// Requirement: T-018
/// Requirement: T-019
/// Requirement: F-015
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_answers_strangers_once_and_old_addresses_not_at_all() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/announcements.rs::host_answers_strangers_once_and_old_addresses_not_at_all";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let other = group_with_members(&mut world, TEST, suite, 1)?;
        begin_member_sessions(&mut world, TEST, &other)?;
        let stranger = other.members.first().cloned().ok_or("the other group has no member")?;
        let line_announcement =
            sent_by_device(&world, stranger.device, ANNOUNCEMENT_WITH_LINE).pop().ok_or("no announcement")?;
        let group = group_with_members(&mut world, TEST, suite, 1)?;
        let host = group.host.device;
        let mut answers = Vec::new();
        for in_a_new_session in [false, false, true, false] {
            if in_a_new_session {
                let call = world.start_session(host)?;
                step_ok(&world, TEST, "api.md 3.1", call)?;
                settle_network(&mut world, TEST)?;
            }
            let mark = world.mark();
            let _ = world.inject(
                Participant::Device(host),
                &line_announcement.from_address,
                line_announcement.bytes.clone(),
            )?;
            answers.push(sent_kinds(&world, host, mark).iter().filter(|kind| **kind == KEY_NOT_IN_GROUP).count());
        }
        check(
            &world,
            required(
                TEST,
                &["T-018"],
                "format C.3, 7.6",
                "the host answers the announcement of a device its group state does not name with one KeyNotInGroup, \
                 the same announcement again with none, and once it has begun a new session with one again and then \
                 with none",
            ),
            &format!("KeyNotInGroup sent for each delivery: {answers:?}"),
            answers == [1, 0, 1, 0],
        )?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        // The member sent the host an addressed session announcement as a new device, after its
        // bootstrap acknowledgement (format 9.9).
        let addressed = sent_by_device(&world, member.device, ADDRESSED_ANNOUNCEMENT)
            .pop()
            .ok_or("the member sent no addressed session announcement")?;
        let call = world.start_session(host)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        world.take_in_flight();
        let claim = discard_claim(
            TEST,
            &["T-019"],
            "format C.3, 7.2",
            "the host discards an addressed session announcement addressed to a session it has ended",
        );
        if !discards(&mut world, claim, host, &addressed.from_address, addressed.bytes)? {
            return Err(Failure::from(format!("{TEST}: T-019 took an announcement addressed to an ended session")));
        }
    }
    Ok(())
}

/// The host after the group closure ends a group member of the closed epoch that never heard of the
/// closure: it answers the member's new session and sends it the group closure with no owner key
/// update before it, and the member stops in the epoch it was in.
///
/// Requirement: T-020
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_after_the_closure_sends_it_alone_to_a_member_of_its_epoch() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/announcements.rs::host_after_the_closure_sends_it_alone_to_a_member_of_its_epoch";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 1)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        world.isolated.push(Participant::Device(member.device));
        let call = world.close_group(group.tool)?;
        step_ok(&world, TEST, "api.md 8, format 6.6", call)?;
        settle_network(&mut world, TEST)?;
        world.isolated.retain(|participant| *participant != Participant::Device(member.device));
        let before = state_of(&mut world, member.device)?;
        let mark = world.mark();
        let call = world.start_session(member.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        let host_sent = sent_kinds(&world, group.host.device, mark);
        let after = state_of(&mut world, member.device)?;
        check(
            &world,
            required(
                TEST,
                &["T-020"],
                "format C.3, 6.6, 9.8",
                "the host after the group closure answers a member of the epoch of the closure with the group closure \
                 and no owner key update: the member stays in its epoch and stops with CPB_STOP_GROUP_CLOSED",
            ),
            &format!(
                "host sent {host_sent:?}; member epoch {} then {}, role {:?}, stop reason {:?}",
                before.epoch, after.epoch, after.role, after.stop_reason
            ),
            !host_sent.contains(&cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE)
                && host_sent.contains(&cpb_message_kind::CPB_MESSAGE_GROUP_CLOSURE)
                && after.epoch == before.epoch
                && after.stop_reason == cpb_stop_reason::CPB_STOP_GROUP_CLOSED,
        )?;
    }
    Ok(())
}

/// The host after the group closure brings a group member that fell behind to the epoch of the
/// closure: it answers the member's new session, sends it the owner key updates it missed and then
/// the group closure, and the member stops.
///
/// Requirement: T-020
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn host_after_the_closure_brings_members_to_its_end() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/announcements.rs::host_after_the_closure_brings_members_to_its_end";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    for suite in suites {
        let mut world = World::new(SEED);
        let group = group_with_members(&mut world, TEST, suite, 1)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        world.isolated.push(Participant::Device(member.device));
        let call = world.update_owner_key(group.tool)?;
        step_ok(&world, TEST, "api.md 8, format 6.5", call)?;
        settle_network(&mut world, TEST)?;
        let call = world.close_group(group.tool)?;
        step_ok(&world, TEST, "api.md 8, format 6.6", call)?;
        settle_network(&mut world, TEST)?;
        world.isolated.retain(|participant| *participant != Participant::Device(member.device));
        let before = state_of(&mut world, member.device)?;
        let mark = world.mark();
        let call = world.start_session(member.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        let host_sent = sent_kinds(&world, group.host.device, mark);
        let after = state_of(&mut world, member.device)?;
        check(
            &world,
            required(
                TEST,
                &["T-020"],
                "format C.3, 6.6, 9.8",
                "the host after the group closure answers the member of the earlier epoch with the owner key update it \
                 missed and the group closure: the member moves one epoch on and stops with CPB_STOP_GROUP_CLOSED",
            ),
            &format!(
                "host sent {host_sent:?}; member epoch {} then {}, role {:?}, stop reason {:?}",
                before.epoch, after.epoch, after.role, after.stop_reason
            ),
            host_sent.contains(&cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE)
                && host_sent.contains(&cpb_message_kind::CPB_MESSAGE_GROUP_CLOSURE)
                && after.epoch == before.epoch.saturating_add(1)
                && after.stop_reason == cpb_stop_reason::CPB_STOP_GROUP_CLOSED,
        )?;
    }
    Ok(())
}

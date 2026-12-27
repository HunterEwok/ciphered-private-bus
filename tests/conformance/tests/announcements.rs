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

use cpb_conformance::catalog::{restart, update_owner_key};
use cpb_conformance::group::{
    Group, approve_held_devices, begin_member_sessions, bootstrap_with_host_code, event_kinds, group_with_members,
    hosted_group, new_device, settle_network, state_of, step, step_ok,
};
use cpb_conformance::manage::close_group;
use cpb_conformance::observe::{
    AnnouncedSession, announced_session, announcement_of, confirm_all_but, held_announcements, names_kind,
    require_suites, required, sent_by_device, sent_kinds, session_announcement, suite_lengths, supported_suites,
};
use cpb_conformance::states::{
    DeviceState, Subject, discard_claim, discards, message_kind, reach, sends_back, snapshot, stays_stopped,
};
use cpb_conformance::{Failure, check, fail_if_any, life_cycle_suite, record};
use cpb_simulator::interface::EventDetail;
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::AfterPowerLoss;
use cpb_simulator::{Envelope, Participant, Start, World};
use cpb_sys::{
    cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role, cpb_status, cpb_stop_reason,
    cpb_suite_lengths,
};

use DeviceState::{Bootstrapped, Host, HostAfterClosure, HostWithoutCertificate, Member, MemberWithoutCertificate};

/// The seed of every run in this file.
const SEED: u64 = 0x414E_4E4F_554E_4345;

const SESSION_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_SESSION_ANNOUNCEMENT;
const ADDRESSED_ANNOUNCEMENT: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT;
const ANNOUNCEMENT_WITH_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_LINE;
const KEY_NOT_IN_GROUP: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP;
/// The address a message of anyone on the network comes from.
const ANYONE_ADDRESS: &[u8] = b"anyone";
const PACKET: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_PACKET;

/// The record of the boot count and the random seed.
const BOOT_COUNT: cpb_record_kind = cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED;
/// `StorePolicy::failure_one_in` under which every write fails, and that under which none does.
const EVERY_WRITE: u64 = 1;
const NO_WRITE: u64 = 0;

/// The states whose rows stop the device at an announcement of a copy of its own key.
const ANNOUNCING_STATES: [DeviceState; 6] =
    [Bootstrapped, MemberWithoutCertificate, Member, HostWithoutCertificate, Host, HostAfterClosure];

/// The row of C.3 for a session announcement in a state.
const fn announcement_row(state: DeviceState) -> &'static str {
    match state {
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
    record(&world, required(test, &[row], "format C.3, 7.3", &expected), &observed, held)?;
    if !held {
        failed.push(format!("{row} {}: {observed}", state.name()));
    }
    if let Some(observed) = raised_session_is_evidence(&world, test, suite, &subject, copy, mark)? {
        failed.push(format!("{row} {}: {observed}", state.name()));
    }
    Ok(())
}

/// What comes between the write of the raised boot count and its confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Between {
    /// Nothing: the application confirms the write.
    Nothing,
    /// The application cannot make the write.
    FailedWrite,
    /// The power fails and the record keeps its old value.
    PowerLoss,
}

/// An announcement of a copy of the device's own key makes it raise its boot count: it asks to write
/// the raised count and announces no session under it before the write is confirmed. A write that fails,
/// or a restart before the write was made, leaves the count as it was, and the same announcement makes
/// the device raise it once more (format 7.3; api.md 5.2). Each device ends stopped, with a session
/// announced under the boot count of the copy.
///
/// Requirement: F-018
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_raised_boot_count_is_written_before_it_is_announced() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/announcements.rs::a_raised_boot_count_is_written_before_it_is_announced";
    let mut failed = Vec::new();
    for state in [Member, Host] {
        for between in [Between::Nothing, Between::FailedWrite, Between::PowerLoss] {
            if let Some(observed) = raised_after(TEST, state, between)? {
                failed.push(format!("{}, {between:?}: {observed}", state.name()));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The boot counts under which `device` announced a session since `mark`.
fn boot_counts_announced(world: &World, device: usize, mark: usize, lengths: &cpb_suite_lengths) -> Vec<u32> {
    world
        .sent_since(Participant::Device(device), mark)
        .iter()
        .filter_map(|envelope| announced_session(&envelope.bytes, lengths))
        .map(|session| session.boot_count)
        .collect()
}

/// The last session announcement of a copy of `device` whose boot count is more than one restart of the
/// device ahead of its own, and that boot count; the copy has no power afterwards and nothing of it is
/// in flight.
fn announcement_of_a_copy(world: &mut World, test: &str, device: usize) -> Result<(Envelope, u32), Failure> {
    /// The sessions the copy begins after its first one.
    const SESSIONS_AHEAD: usize = 2;
    let (copy, mut boot_count) = start_copy(world, test, device)?;
    for _ in 0..SESSIONS_AHEAD {
        let _ = world.take_in_flight();
        let call = world.start_session(copy)?;
        step_ok(world, test, "api.md 3.1", call)?;
        boot_count = state_of(world, copy)?.boot_count;
    }
    let sent = world
        .take_in_flight()
        .into_iter()
        .find(|envelope| envelope.from == Participant::Device(copy) && session_announcement(&envelope.bytes).is_some())
        .ok_or("the copy announced no session")?;
    world.devices.get_mut(copy).ok_or("no such device")?.power_off();
    Ok((sent, boot_count))
}

/// One run of `a_raised_boot_count_is_written_before_it_is_announced`; gives what was not as it says.
fn raised_after(test: &str, state: DeviceState, between: Between) -> Result<Option<String>, Failure> {
    let suite = life_cycle_suite();
    let lengths = suite_lengths(suite).ok_or("the library gives no lengths for a suite it supports")?;
    let mut world = World::new(SEED);
    let device = reach(&mut world, test, state, suite)?.device;
    let participant = Participant::Device(device);
    let (announcement, boot_count) = announcement_of_a_copy(&mut world, test, device)?;
    let start = world.mark();
    world.store_policy.hold = true;
    let _ = world.inject(participant, &announcement.from_address, announcement.bytes.clone())?;
    let asked = confirm_all_but(&mut world, device, BOOT_COUNT)?;
    let early = boot_counts_announced(&world, device, start, &lengths);
    match between {
        Between::Nothing => {}
        Between::FailedWrite => {
            world.store_policy.failure_one_in = EVERY_WRITE;
            world.answer_picked_stores(device, |pending| names_kind(pending, BOOT_COUNT))?;
            world.store_policy.failure_one_in = NO_WRITE;
        }
        Between::PowerLoss => world.lose_power_choosing(device, |_| AfterPowerLoss::Old)?,
    }
    let unwritten =
        if between == Between::Nothing { Vec::new() } else { boot_counts_announced(&world, device, start, &lengths) };
    world.store_policy.hold = false;
    if between == Between::PowerLoss {
        let call = world.start_device(device, Start::default())?;
        step_ok(&world, test, "api.md 3.1", call)?;
    } else {
        world.answer_held_stores(device)?;
    }
    settle_network(&mut world, test)?;
    let before_again = boot_counts_announced(&world, device, start, &lengths);
    if between != Between::Nothing {
        let _ = world.inject(participant, &announcement.from_address, announcement.bytes)?;
        settle_network(&mut world, test)?;
    }
    let after = state_of(&mut world, device)?;
    let announced = boot_counts_announced(&world, device, start, &lengths);
    let kept_back = !early.contains(&boot_count)
        && !unwritten.contains(&boot_count)
        && (between == Between::Nothing || !before_again.contains(&boot_count));
    let stopped = after.role == cpb_role::CPB_ROLE_STOPPED
        && after.stop_reason == cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED
        && after.boot_count == boot_count
        && announced.contains(&boot_count);
    let claim = required(
        test,
        &["F-018"],
        "format 7.3; api.md 5.2",
        "a device given an announcement under its own key with a higher boot count asks to write \
         CPB_RECORD_BOOT_COUNT_AND_SEED and announces no session with that boot count before the write is \
         confirmed; after a failed write, or a restart that kept the old record, the same announcement makes it \
         raise the count again; it ends stopped with CPB_STOP_OWN_KEY_COPIED, a session announced with that boot \
         count",
    );
    let observed = format!(
        "{between:?}: the copy announced {boot_count}; asked to write {asked}; announced before the confirmation \
         {early:?}, before the announcement came again {before_again:?}, in all {announced:?}; role {:?}, stop reason \
         {:?}, boot count {}",
        after.role, after.stop_reason, after.boot_count
    );
    let held = asked && kept_back && stopped;
    record(&world, claim, &observed, held)?;
    Ok((!held).then_some(observed))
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
    Ok((record(world, required(test, &[row], "format 7.3", &expected), &observed, held)? == Outcome::Failed)
        .then_some(observed))
}

/// A copy of the device, started from its records, announces a higher boot count with the same
/// key: the device in each state that announces sessions stops, its own key copied.
///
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

/// A device that took an announcement of its own key under a boot count it had not reached raises its boot
/// count, announces its session under it and stops. Asked for another session it begins none, and after a
/// restart it is still stopped and announces no session, under that boot count or another (format 7.3, C.3;
/// api.md 3.3).
///
/// Requirement: F-018
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_device_that_raised_its_boot_count_announces_no_other_session() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/announcements.rs::a_device_that_raised_its_boot_count_announces_no_other_session";
    let suite = life_cycle_suite();
    let lengths = suite_lengths(suite).ok_or("the library gives no lengths for a suite it supports")?;
    let mut failed = Vec::new();
    for state in ANNOUNCING_STATES {
        let mut world = World::new(SEED);
        let device = reach(&mut world, TEST, state, suite)?.device;
        let (announcement, boot_count) = announcement_of_a_copy(&mut world, TEST, device)?;
        let mark = world.mark();
        let _ = world.inject(Participant::Device(device), &announcement.from_address, announcement.bytes)?;
        settle_network(&mut world, TEST)?;
        let raised = boot_counts_announced(&world, device, mark, &lengths);
        let stopped = state_of(&mut world, device)?;
        let mark = world.mark();
        let call = world.start_session(device)?;
        settle_network(&mut world, TEST)?;
        let sent = sent_kinds(&world, device, mark);
        let expected = format!(
            "in the state {} a device that takes an announcement of its own key under a boot count it has not reached \
             announces a session with that boot count and stops; then cpb_core_start_session returns \
             CPB_STATUS_STOPPED and it sends nothing",
            state.name()
        );
        let observed = format!(
            "the copy announced {boot_count}, the device {raised:?}; role {:?}; asked for another session {:?}, sent \
             {sent:?}",
            stopped.role, call.status
        );
        let held = raised.contains(&boot_count)
            && stopped.role == cpb_role::CPB_ROLE_STOPPED
            && call.status == cpb_status::CPB_STATUS_STOPPED
            && sent.is_empty();
        let claim = required(TEST, &["F-018"], "format 7.3, C.3; api.md 3.3", &expected);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(format!("{}: {observed}", state.name()));
        }
        stays_stopped(&mut world, TEST, device, cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED)?;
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
/// `KeyNotInGroup`, once for each session of the key in each of its own sessions, so the same announcement once
/// more in its next session; it discards an addressed session announcement addressed to a session it has ended.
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
            // With its line the member sends addressed announcements too, which name another device.
            sent_by_device(&world, stranger.device, ANNOUNCEMENT_WITH_LINE)
                .into_iter()
                .rfind(|envelope| session_announcement(&envelope.bytes).is_some())
                .ok_or("the stranger announced no session")?;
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

/// The host starts again while it holds the admission request of a device it bootstrapped, and so holds no session
/// of that device. The device, which goes on in its session, answers the new session of the host with an addressed
/// session announcement alone. The host takes it as the beginning of a session it does not hold, by the same checks
/// as any other, and answers it: the device, once the group owner admits it, gets the group state that names it and
/// is ready (format 7.2, 7.5, 9.9).
///
/// Requirement: T-019
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_that_started_again_takes_the_answer_of_a_bootstrapped_device() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/announcements.rs::a_host_that_started_again_takes_the_answer_of_a_bootstrapped_device";
    const NAME: &str = "new device";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let mut world = World::new(SEED);
        let mut group = hosted_group(&mut world, TEST, suite)?;
        let host = group.host.device;
        let device = new_device(&mut world, TEST, NAME, suite)?;
        bootstrap_with_host_code(&mut world, TEST, &group, device, NAME.as_bytes())?;
        let boot_count = state_of(&mut world, device)?.boot_count;
        let mark = world.mark();
        restart(&mut world, TEST, host)?;
        let given = sent_kinds(&world, device, mark);
        step(
            &world,
            TEST,
            "format 7.2, C.3",
            "the bootstrapped device answers the new session of its host with one addressed session announcement, \
             without a line, and nothing else",
            &format!("sent {given:?}"),
            given == [ADDRESSED_ANNOUNCEMENT],
        )?;
        let discards = world
            .logs_since(Participant::Device(host), mark)
            .iter()
            .filter(|log| log.status == cpb_status::CPB_STATUS_DISCARDED)
            .map(|log| log.check)
            .collect::<Vec<_>>();
        let answers = sent_kinds(&world, host, mark).iter().filter(|kind| **kind == ADDRESSED_ANNOUNCEMENT).count();
        approve_held_devices(&mut world, TEST, &mut group)?;
        let (named, seen) = (state_of(&mut world, host)?, state_of(&mut world, device)?);
        let expected = "a host that started again takes the addressed session announcement of a device it bootstrapped, \
                        whose session it does not hold: it discards nothing and answers with one of its own; the \
                        device, still in the same session, is a group member, ready, in the group state approved then";
        let observed = format!(
            "{suite:?}: checks of what the host discarded {discards:?}, addressed session announcements it sent \
             {answers}; the device: role {:?}, ready {}, epoch {}, group state {}, boot count {boot_count} then {} \
             (host: epoch {}, group state {})",
            seen.role,
            seen.ready,
            seen.epoch,
            seen.group_state_number,
            seen.boot_count,
            named.epoch,
            named.group_state_number
        );
        let held = discards.is_empty()
            && answers == 1
            && seen.role == cpb_role::CPB_ROLE_MEMBER
            && seen.ready
            && seen.boot_count == boot_count
            && (seen.epoch, seen.group_state_number) == (named.epoch, named.group_state_number);
        let claim = required(TEST, &["T-019"], "format 7.2, 7.5, 9.9, C.3", expected);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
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
        close_group(&mut world, TEST, &group)?;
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
                "format C.3, 6.6, 7.3",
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
        update_owner_key(&mut world, TEST, &group)?;
        close_group(&mut world, TEST, &group)?;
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
                "format C.3, 6.6, 7.3",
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

/// The two announcements a copy of a device sent in one session: the one to all devices and the one it
/// addressed to another device, in answer to the announcement of that device.
struct OfACopy {
    to_all: Envelope,
    addressed: Envelope,
    session: AnnouncedSession,
}

/// A copy of `device` begins a session out of its hearing and answers a device it exchanges packets with;
/// then it has no power.
fn announcements_of_a_copy(
    world: &mut World,
    test: &str,
    device: usize,
    lengths: &cpb_suite_lengths,
) -> Result<OfACopy, Failure> {
    let participant = Participant::Device(device);
    world.isolated.push(participant);
    let mark = world.mark();
    let (copy, _) = start_copy(world, test, device)?;
    settle_network(world, test)?;
    world.isolated.retain(|isolated| *isolated != participant);
    world.devices.get_mut(copy).ok_or("no such device")?.power_off();
    let sent: Vec<Envelope> = world.sent_since(Participant::Device(copy), mark).into_iter().cloned().collect();
    let is_addressed =
        |envelope: &&Envelope| announcement_of(&envelope.bytes).and_then(message_kind) == Some(ADDRESSED_ANNOUNCEMENT);
    let addressed = sent.iter().find(is_addressed).ok_or("the copy addressed no announcement to another device")?;
    let to_all = sent
        .iter()
        .find(|envelope| session_announcement(&envelope.bytes).is_some())
        .ok_or("the copy announced no session")?;
    let session = announced_session(&to_all.bytes, lengths).ok_or("not a session announcement")?;
    Ok(OfACopy { to_all: to_all.clone(), addressed: addressed.clone(), session })
}

/// What an announcement under the device's own key made of the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Made {
    /// It stopped, its own key copied.
    Stopped,
    /// It discarded the message, and nothing changed.
    Nothing,
    /// Anything else.
    Another,
}

/// Gives the device an announcement under its own key; gives what it made of the device, and what was
/// observed.
fn given_its_own_key(
    world: &mut World,
    test: &str,
    device: usize,
    envelope: Envelope,
    lengths: &cpb_suite_lengths,
) -> Result<(Made, Vec<u32>, String), Failure> {
    let participant = Participant::Device(device);
    let before = snapshot(world, device)?;
    let mark = world.mark();
    let status = world.inject(participant, &envelope.from_address, envelope.bytes)?.status;
    settle_network(world, test)?;
    let state = state_of(world, device)?;
    let announced = boot_counts_announced(world, device, mark, lengths);
    let sent = sent_kinds(world, device, mark);
    let events = event_kinds(world, participant, mark);
    let made =
        if state.role == cpb_role::CPB_ROLE_STOPPED && state.stop_reason == cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED {
            Made::Stopped
        } else if status == cpb_status::CPB_STATUS_DISCARDED && sent.is_empty() && snapshot(world, device)? == before {
            Made::Nothing
        } else {
            Made::Another
        };
    let observed = format!(
        "{made:?}: returned {status:?}, role {:?}, stop reason {:?}, boot count {}; sent {sent:?}, boot counts \
         announced {announced:?}; events: {events}",
        state.role, state.stop_reason, state.boot_count
    );
    Ok((made, announced, observed))
}

/// The states in which a device is given an announcement of a copy addressed to another device, and the row
/// of C.3 for it.
const GIVEN_AN_ADDRESSED_ONE: [(DeviceState, &str); 3] = [(Bootstrapped, "T-014"), (Member, "T-014"), (Host, "T-019")];

/// A copy of a device answers another device with an addressed session announcement, whose boot count is above
/// that of the device. The device is given that message, which is addressed to another: as the signature is
/// that of its own key, it raises its boot count, announces a session with it and stops, as for a session
/// announcement of the copy (format 7.2, 7.3).
///
/// Requirement: F-018
/// Requirement: T-014
/// Requirement: T-019
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_announcement_of_a_copy_addressed_to_another_device_stops_it() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/announcements.rs::an_announcement_of_a_copy_addressed_to_another_device_stops_it";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let lengths = suite_lengths(suite).ok_or("the library gives no lengths of a suite it supports")?;
        for (state, row) in GIVEN_AN_ADDRESSED_ONE {
            let mut world = World::new(SEED);
            let device = reach(&mut world, TEST, state, suite)?.device;
            let copy = announcements_of_a_copy(&mut world, TEST, device, &lengths)?;
            let own = state_of(&mut world, device)?.boot_count;
            let (made, announced, seen) = given_its_own_key(&mut world, TEST, device, copy.addressed, &lengths)?;
            let expected = format!(
                "in the state {} an addressed session announcement signed with the device's own key, addressed to \
                 another device, with a boot count above its own makes it raise its boot count to that value, announce \
                 a session with it and stop with CPB_STOP_OWN_KEY_COPIED",
                state.name()
            );
            let count = copy.session.boot_count;
            let observed = format!("boot count {own}, that of the copy {count}; {seen}");
            let requirements = ["F-018", row];
            let claim = required(TEST, &requirements, "format 7.2, 7.3, C.3", &expected);
            let held = own < count && made == Made::Stopped && announced.contains(&count);
            if record(&world, claim, &observed, held)? == Outcome::Failed {
                failed.push(format!("{row} {suite:?} {}: {observed}", state.name()));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A device and its copy each begin a session under one boot count, with a session key pair of its own. The
/// device is given the session announcement of the copy, and in another run the one the copy addressed to
/// another device. Either is, with the announcement of its own session, valid evidence that its key is copied:
/// the device stops, also after a restart (format 7.2, 7.3; goal 8).
///
/// Requirement: T-012
/// Requirement: T-013
/// Requirement: T-014
/// Requirement: T-018
/// Requirement: T-019
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn either_announcement_of_a_copy_under_its_boot_count_stops_a_device() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/announcements.rs::either_announcement_of_a_copy_under_its_boot_count_stops_a_device";
    let suites = supported_suites();
    require_suites(TEST, &suites)?;
    let mut failed = Vec::new();
    for suite in suites {
        let lengths = suite_lengths(suite).ok_or("the library gives no lengths of a suite it supports")?;
        for (state, addressed_row) in GIVEN_AN_ADDRESSED_ONE {
            for is_addressed in [false, true] {
                let (row, kind) = if is_addressed {
                    (addressed_row, "an addressed session announcement to another device")
                } else {
                    (announcement_row(state), "a session announcement")
                };
                let mut world = World::new(SEED);
                let (device, made, seen) = under_one_boot_count(&mut world, TEST, (state, suite), &lengths, |copy| {
                    if is_addressed { copy.addressed } else { copy.to_all }
                })?;
                let expected = format!(
                    "in the state {} {kind}, signed with the device's own key, with its own boot count and another \
                     session public key, is with its own announcement evidence that its key is copied: the device stops \
                     with CPB_STOP_OWN_KEY_COPIED",
                    state.name()
                );
                let requirements = [row];
                let claim = required(TEST, &requirements, "format 7.2, 7.3; goals, goal 8", &expected);
                if record(&world, claim, &seen, made == Made::Stopped)? == Outcome::Failed {
                    failed.push(format!("{row} {suite:?} {}, {kind}: {seen}", state.name()));
                } else {
                    stays_stopped(&mut world, TEST, device, cpb_stop_reason::CPB_STOP_OWN_KEY_COPIED)?;
                }
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A device in `state` begins a session under the boot count its copy announced, and is given the message of
/// the copy that `given` picks; gives the device, what the message made of it, and what was observed.
fn under_one_boot_count(
    world: &mut World,
    test: &str,
    (state, suite): (DeviceState, cpb_cipher_suite),
    lengths: &cpb_suite_lengths,
    given: impl Fn(OfACopy) -> Envelope,
) -> Result<(usize, Made, String), Failure> {
    let device = reach(world, test, state, suite)?.device;
    let copy = announcements_of_a_copy(world, test, device, lengths)?;
    let mark = world.mark();
    let call = world.start_session(device)?;
    step_ok(world, test, "api.md 3.1", call)?;
    // Nobody hears the session of the device: the others hold that of the copy.
    let _ = world.take_in_flight();
    let own = world
        .sent_since(Participant::Device(device), mark)
        .iter()
        .find_map(|envelope| announced_session(&envelope.bytes, lengths))
        .ok_or("the device announced no session")?;
    step(
        world,
        test,
        "format 7.1, 7.3",
        "a device and its copy begin a session under one boot count, each with its own session key pair",
        &format!(
            "boot count {}, that of the copy {}; one session public key {}",
            own.boot_count,
            copy.session.boot_count,
            own.session_key == copy.session.session_key
        ),
        own.boot_count == copy.session.boot_count && own.session_key != copy.session.session_key,
    )?;
    let (made, _, observed) = given_its_own_key(world, test, device, given(copy), lengths)?;
    Ok((device, made, observed))
}

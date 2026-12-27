// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The removal notice reaches a device that lost it (format 7.6). The host answers each session of a key that its
//! group state does not name once in each of its own sessions, in both steps: an announcement given again gets
//! nothing, and a device that begins a new session is answered again, so that no lost answer and no session that
//! began meanwhile keeps a removed device from learning of its removal while the host stays in its session.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{Captured, captured_host_with_members, supported_suites};
use cpb_conformance::catalog::remove_member;
use cpb_conformance::group::{Group, Member, event_kinds, group_with_members, settle_network, state_of, step, step_ok};
use cpb_conformance::json::Value;
use cpb_conformance::judge::named_session;
use cpb_conformance::observe::{holds_record, required};
use cpb_conformance::states::{DeviceState, discard_claim, discards, expect_state, message_kind, stop_reasons};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_cipher_suite, cpb_message_kind, cpb_record_kind, cpb_role, cpb_stop_reason};

/// The seed of every run in this file.
const SEED: u64 = 0x5245_4D4F_5645;
/// The group members before one is removed.
const TWO_MEMBERS: usize = 2;
const KEY_NOT_IN_GROUP: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP;
const ANNOUNCEMENT_WITH_STATE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ANNOUNCEMENT_WITH_STATE;
const HOST_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_HOST_LINE;
/// The sessions the removed device begins under a captured host.
const TWO_SESSIONS: usize = 2;
/// How often the host answers a message that it is given twice.
const FIRST_ALONE: [usize; 2] = [1, 0];

/// A group whose host took a group state without a member that heard nothing of it.
struct Unaware {
    world: World,
    group: Group,
    removed: Member,
}

fn with_an_unaware_member(test: &str, suite: cpb_cipher_suite) -> Result<Unaware, Failure> {
    let mut world = World::new(SEED);
    let mut group = group_with_members(&mut world, test, suite, TWO_MEMBERS)?;
    let removed = remove_unheard(&mut world, test, &mut group)?;
    Ok(Unaware { world, group, removed })
}

/// The group owner removes the first group member while nothing reaches it.
fn remove_unheard(world: &mut World, test: &str, group: &mut Group) -> Result<Member, Failure> {
    let removed = group.members.first().cloned().ok_or("the group has no member")?;
    let participant = Participant::Device(removed.device);
    world.isolated.push(participant);
    remove_member(world, test, group, &removed)?;
    world.isolated.retain(|isolated| *isolated != participant);
    let _ = world.take_in_flight();
    Ok(removed)
}

/// What the host sent for the messages of one step of the removal notice, which it was given twice.
struct Answers {
    /// How many answers each time brought.
    counts: Vec<usize>,
    /// The answers, which are on their way to nobody.
    sent: Vec<Envelope>,
}

impl Unaware {
    /// The removed device begins a session; gives what it sends, which reaches nobody.
    fn begins_a_session(&mut self, test: &str) -> Result<Vec<Envelope>, Failure> {
        let call = self.world.start_session(self.removed.device)?;
        step_ok(&self.world, test, "api.md 3.1, format 7.1", call)?;
        let from = Participant::Device(self.removed.device);
        Ok(self.world.take_in_flight().into_iter().filter(|envelope| envelope.from == from).collect())
    }

    /// Gives `messages` to `device`; gives the messages of `kind` it then sends, which reach nobody.
    fn gives(
        &mut self,
        device: usize,
        messages: &[Envelope],
        kind: cpb_message_kind,
    ) -> Result<Vec<Envelope>, Failure> {
        let participant = Participant::Device(device);
        let mark = self.world.mark();
        for envelope in messages {
            let _ = self.world.inject(participant, &envelope.from_address, envelope.bytes.clone())?;
        }
        let _ = self.world.take_in_flight();
        let sent = self.world.sent_since(participant, mark);
        Ok(sent.into_iter().filter(|envelope| message_kind(&envelope.bytes) == Some(kind)).cloned().collect())
    }

    /// Gives `messages` to the host twice.
    fn gives_the_host_twice(&mut self, messages: &[Envelope], kind: cpb_message_kind) -> Result<Answers, Failure> {
        let host = self.group.host.device;
        let mut sent = self.gives(host, messages, kind)?;
        let again = self.gives(host, messages, kind)?;
        let counts = vec![sent.len(), again.len()];
        sent.extend(again);
        Ok(Answers { counts, sent })
    }

    /// The two steps of the removal notice for the announcement `announced`, whose messages the host is given twice
    /// each; the `HostLine` reaches nobody.
    fn is_answered(&mut self, announced: &[Envelope]) -> Result<Notice, Failure> {
        let told = self.gives_the_host_twice(announced, KEY_NOT_IN_GROUP)?;
        let shown = self.gives(self.removed.device, &told.sent, ANNOUNCEMENT_WITH_STATE)?;
        let lines = self.gives_the_host_twice(&shown, HOST_LINE)?;
        Ok(Notice { told, shown: shown.len(), lines })
    }

    /// Whether the device, given `host_lines`, stops as removed and keeps that.
    fn learns_its_removal(&mut self, host_lines: &[Envelope]) -> Result<(bool, String), Failure> {
        let device = self.removed.device;
        let mark = self.world.mark();
        let _ = self.gives(device, host_lines, HOST_LINE)?;
        stopped_as_removed(&mut self.world, device, mark)
    }
}

/// What the host and the removed device sent in the two steps.
struct Notice {
    told: Answers,
    /// How many `AnnouncementWithState` the device sent.
    shown: usize,
    lines: Answers,
}

impl Notice {
    /// Each side answered once.
    fn is_given_once(&self) -> bool {
        self.told.counts == FIRST_ALONE && self.shown == 1 && self.lines.counts == FIRST_ALONE
    }

    /// The session each `KeyNotInGroup` names, with the key.
    fn sessions(&self) -> Vec<Vec<u8>> {
        self.told.sent.iter().filter_map(|envelope| named_session(&envelope.bytes)).map(<[u8]>::to_vec).collect()
    }
}

impl std::fmt::Display for Notice {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "KeyNotInGroup for each delivery {:?}, AnnouncementWithState {}, HostLine for each delivery {:?}",
            self.told.counts, self.shown, self.lines.counts
        )
    }
}

fn stopped_as_removed(world: &mut World, device: usize, mark: usize) -> Result<(bool, String), Failure> {
    let state = state_of(world, device)?;
    let kept = holds_record(world, device, cpb_record_kind::CPB_RECORD_REMOVED);
    let has_stopped = kept
        && state.role == cpb_role::CPB_ROLE_STOPPED
        && state.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED
        && stop_reasons(world, device, mark) == [cpb_stop_reason::CPB_STOP_REMOVED.0];
    let observed = format!(
        "role {:?}, stop reason {:?}, record of the removal kept {kept}, events: {}",
        state.role,
        state.stop_reason,
        event_kinds(world, Participant::Device(device), mark)
    );
    Ok((has_stopped, observed))
}

/// The announcement of a removed device, given to the host again in the same session of both, brings no second
/// `KeyNotInGroup`, and its `AnnouncementWithState` no second `HostLine`.
///
/// Requirement: T-018
/// Requirement: T-033
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_answers_a_session_of_a_removed_device_once() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/removal_notice.rs::a_host_answers_a_session_of_a_removed_device_once";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut unaware = with_an_unaware_member(TEST, suite)?;
        let announced = unaware.begins_a_session(TEST)?;
        let notice = unaware.is_answered(&announced)?;
        let claim = required(
            TEST,
            &["T-018", "T-033"],
            "format 7.6, C.3",
            "the host answers the announcement of a device it does not name with one KeyNotInGroup and its \
             AnnouncementWithState with one HostLine; the same messages again, in the same sessions, get nothing",
        );
        let observed = format!("{suite:?}: {notice}");
        if record(&unaware.world, claim, &observed, notice.is_given_once())? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The write of the first group state certificate of the group state without the removed device is not confirmed yet,
/// so the host holds no certificate of it. It answers the device in both steps all the same, once each: what shows
/// the removal is the owner signature and the proof of absence, not a certificate. The device stops as removed.
///
/// Requirement: T-026
/// Requirement: T-033
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_without_a_certificate_shows_a_device_its_removal() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/removal_notice.rs::a_host_without_a_certificate_shows_a_device_its_removal";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let mut group = group_with_members(&mut world, TEST, suite, TWO_MEMBERS)?;
        let host = group.host.device;
        world.left_unconfirmed.push((host, cpb_record_kind::CPB_RECORD_GROUP_STATE_CERTIFICATE));
        let removed = remove_unheard(&mut world, TEST, &mut group)?;
        expect_state(&mut world, TEST, host, DeviceState::HostWithoutCertificate)?;
        let mut unaware = Unaware { world, group, removed };
        let announced = unaware.begins_a_session(TEST)?;
        let notice = unaware.is_answered(&announced)?;
        let claim = required(
            TEST,
            &["T-033"],
            "format 7.6, C.3",
            "a host that has not stored the first certificate of its group state answers a device this does not name \
             with one KeyNotInGroup, and its AnnouncementWithState with one HostLine; the same messages again get \
             nothing",
        );
        let observed = format!("{suite:?}: {notice}");
        if record(&unaware.world, claim, &observed, notice.is_given_once())? == Outcome::Failed {
            failed.push(observed);
            continue;
        }
        expect_state(&mut unaware.world, TEST, host, DeviceState::HostWithoutCertificate)?;
        let (has_stopped, observed) = unaware.learns_its_removal(&notice.lines.sent)?;
        let expected = "the device takes the HostLine of a host without a certificate, keeps CPB_RECORD_REMOVED and \
                        stops with CPB_STOP_REMOVED";
        let claim = required(TEST, &["T-026"], "format 7.4, 7.6, C.3", expected);
        if record(&unaware.world, claim, &observed, has_stopped)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The `HostLine` with the removal is lost and the device begins a new session: in the same session of its own the
/// host answers the new one in both steps, once each, and the device stops as removed.
///
/// Requirement: T-018
/// Requirement: T-026
/// Requirement: T-033
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_answers_each_session_of_a_removed_device() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/removal_notice.rs::a_host_answers_each_session_of_a_removed_device";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut unaware = with_an_unaware_member(TEST, suite)?;
        let announced = unaware.begins_a_session(TEST)?;
        let former = unaware.is_answered(&announced)?;
        let announced = unaware.begins_a_session(TEST)?;
        let notice = unaware.is_answered(&announced)?;
        let are_of_two_sessions = former.sessions() != notice.sessions();
        let claim = required(
            TEST,
            &["T-018", "T-033"],
            "format 7.6, C.3",
            "a host that answered a session of a device it does not name answers the next session of the same key, in \
             the same session of its own, with one KeyNotInGroup that names that session and with one HostLine",
        );
        let observed = format!(
            "{suite:?}: first session: {former}; next session: {notice}; two sessions named: {are_of_two_sessions}"
        );
        let held = former.is_given_once() && notice.is_given_once() && are_of_two_sessions;
        if record(&unaware.world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
            continue;
        }
        let (has_stopped, observed) = unaware.learns_its_removal(&notice.lines.sent)?;
        let expected = "the device takes the HostLine of its next session, keeps CPB_RECORD_REMOVED and stops with \
                        CPB_STOP_REMOVED";
        let claim = required(TEST, &["T-026"], "format 7.4, 7.6, C.3", expected);
        if record(&unaware.world, claim, &observed, has_stopped)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A removed device begins a new session while the answer to the one before is on its way: it discards that
/// `KeyNotInGroup`, which names its former session, and the host answers the announcement of the new session, so that
/// the device learns of its removal in it.
///
/// Requirement: T-018
/// Requirement: T-026
/// Requirement: T-030
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_removed_device_that_changed_its_session_meanwhile_learns_its_removal() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/removal_notice.rs::a_removed_device_that_changed_its_session_meanwhile_learns_its_removal";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut unaware = with_an_unaware_member(TEST, suite)?;
        let device = unaware.removed.device;
        let former = unaware.begins_a_session(TEST)?;
        let late = unaware.gives(unaware.group.host.device, &former, KEY_NOT_IN_GROUP)?;
        let [late] = late.as_slice() else {
            let observed = format!("{suite:?}: {} KeyNotInGroup", late.len());
            let expected = "the host answers the announcement of a device it does not name with one KeyNotInGroup";
            step(&unaware.world, TEST, "format 7.6", expected, &observed, false)?;
            continue;
        };
        let announced = unaware.begins_a_session(TEST)?;
        let expected = "a device discards a KeyNotInGroup that names its former session: CPB_STATUS_DISCARDED, nothing \
                        sent, stored or reported";
        let claim = discard_claim(TEST, &["T-030"], "format 7.6, C.3", expected);
        if !discards(&mut unaware.world, claim, device, &late.from_address, late.bytes.clone())? {
            failed.push(format!("{suite:?}: the KeyNotInGroup of the former session was not discarded"));
        }
        let notice = unaware.is_answered(&announced)?;
        let (has_stopped, stopped) = unaware.learns_its_removal(&notice.lines.sent)?;
        let claim = required(
            TEST,
            &["T-018", "T-026"],
            "format 7.6, C.3",
            "the host, in the session in which it answered the former session of the device, answers the new one, and \
             the device learns of its removal in it",
        );
        let observed = format!("{suite:?}: {notice}; {stopped}");
        if record(&unaware.world, claim, &observed, notice.is_given_once() && has_stopped)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The same with a captured host: what it answers to the first session of the removed device is lost, and the device
/// learns of its removal in its next session, while the host stays in its own.
///
/// Requirement: T-026
/// Requirement: T-030
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_removed_device_learns_its_removal_from_a_captured_host_in_its_next_session() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/removal_notice.rs::a_removed_device_learns_its_removal_from_a_captured_host_in_its_next_session";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (mut group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, TWO_MEMBERS)?;
        captured.set(&mut world, &host, "answer_unknown_keys", Value::Bool(true))?;
        let removed = remove_unheard(&mut world, TEST, &mut group)?;
        let participant = Participant::Device(removed.device);
        let mark = world.mark();
        for is_lost in [true, false] {
            if is_lost {
                world.isolated.push(participant);
            }
            let call = world.start_session(removed.device)?;
            step_ok(&world, TEST, "api.md 3.1, format 7.1", call)?;
            settle_network(&mut world, TEST)?;
            world.isolated.retain(|isolated| *isolated != participant);
        }
        let told = world
            .sent_since(Participant::Captured(host.position), mark)
            .into_iter()
            .filter(|envelope| message_kind(&envelope.bytes) == Some(KEY_NOT_IN_GROUP))
            .count();
        let expected = "the host answers each of the two sessions of the device with one KeyNotInGroup";
        step(&world, TEST, "format 7.6", expected, &format!("KeyNotInGroup {told}"), told == TWO_SESSIONS)?;
        let (has_stopped, observed) = stopped_as_removed(&mut world, removed.device, mark)?;
        let expected = "a device whose removal notice was lost answers the KeyNotInGroup of its next session and stops \
                        as removed with the HostLine that follows";
        let claim = required(TEST, &["T-026", "T-030"], "format 7.4, 7.6, C.3", expected);
        if record(&world, claim, &observed, has_stopped)? == Outcome::Failed {
            failed.push(format!("{suite:?}: {observed}"));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

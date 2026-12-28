// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A session announcement that comes without a line, addressed or not, from a device whose session the receiver
//! holds: one with a lower boot count, and one with the same boot count and another session public key (format 7.2,
//! 7.3, 7.5). A group member takes one only from its host. What a receiver knows of a session from a bootstrapping
//! exchange alone is no announcement: it has none to send back and none to make copied key evidence of. What a
//! bootstrapped device takes and refuses once it holds evidence about the key of its host, and what a host does with
//! an announcement of a new device at each step of the bootstrapping of that device.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use std::collections::BTreeSet;

use cpb_conformance::announcements::{all_announced, alone};
use cpb_conformance::captured::{
    BOOTSTRAPPING, Captured, CapturedDevice, Content, bootstrap_captured_device, bootstrap_with_captured_code,
    bytes_of, captured_host_group, captured_host_with_members, join, sealed, start_and_pair, steps_since,
    supported_suites, took_step,
};
use cpb_conformance::catalog::restart;
use cpb_conformance::group::{
    Group, approve_held_devices, begin_member_sessions, event_kinds, group_with_members, hosted_group, new_device,
    settle_network, state_of, step, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::manage::close_group;
use cpb_conformance::observe::{deliver_holding, holds_record, reported_kind, required, sent_kinds, sent_to};
use cpb_conformance::states::{
    DeviceState, discard_claim, done_in_place_of_a_discard, expect_state, message_kind, sends_back,
};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{
    cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role, cpb_status,
    cpb_stop_reason,
};

/// The seed of every run in this file.
const SEED: u64 = 0x414C_4F4E_4541_4E4E;
/// One core group member beside the captured device.
const ONE_MEMBER: usize = 1;
/// The name of the captured device that is not the host.
const CAPTURED_NAME: &str = "captured device";
/// The name of a core device that a captured host bootstraps.
const NEW_DEVICE_NAME: &str = "new device";
/// The boot count a captured device begins its next session above, so that lower ones exist.
const BOOT_COUNTS_BEFORE: i128 = 4;
/// A boot count below that of the session.
const LOWER_BOOT_COUNT: i128 = 2;
/// How long a bootstrapping code of the core host is valid.
const CODE_VALID_SECONDS: u32 = 600;
/// The mark before everything a run sends.
const START_OF_THE_RUN: usize = 0;
/// How many addressed session announcements a device makes for a pipe.
const ONE_FOR_THE_PIPE: usize = 1;
/// The kind of the message that begins a pipe.
const ADDRESSED: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_ADDRESSED_SESSION_ANNOUNCEMENT;
/// The kind of the message that carries copied key evidence.
const EVIDENCE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_COPIED_KEY_EVIDENCE;
/// The records that keep a copied key: the evidence, or the reference once the evidence is passed on.
const COPIED_KEY_RECORDS: [cpb_record_kind; 2] =
    [cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE, cpb_record_kind::CPB_RECORD_COPIED_KEY_REFERENCE];

/// The core device that is given the announcements, and what it is to the captured device that signs them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Receiver {
    /// A group member; the captured device is its host.
    MemberOfTheHost,
    /// The host; the captured device is a group member.
    Host,
    /// The host after the group closure; the captured device is a group member that missed the closure.
    HostAfterClosure,
}

/// The kind of the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    /// An `AddressedSessionAnnouncement` to the current session of the receiver.
    Addressed,
    /// A `SessionAnnouncement`.
    ToAll,
}

/// The session a message announces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Session {
    /// The current session of the captured device.
    Current,
    /// One with a boot count below that of the current session.
    Lower,
    /// One with the boot count of the current session and another session public key.
    AnotherKey,
}

/// A core device and a captured one whose session it holds or knows.
struct Scene {
    world: World,
    captured: Captured,
    receiver: usize,
    reference: Vec<u8>,
    sender: CapturedDevice,
    /// The announcements of the current session of the captured device that the receiver may hold, each without a
    /// line.
    sent: Vec<Vec<u8>>,
}

/// What a device did with an announcement.
struct Taken {
    status: cpb_status,
    /// The kinds of the messages it sent at once.
    sent: Vec<cpb_message_kind>,
    /// All of it, for a result line.
    observed: String,
}

/// The next session of the captured device has a boot count that leaves room for lower ones.
fn leave_room_below(world: &mut World, captured: &Captured, device: &CapturedDevice) -> Result<(), Failure> {
    captured.set(world, device, "boot_count", Value::Number(BOOT_COUNTS_BEFORE))
}

impl Scene {
    /// The two hold a pipe, so the receiver has taken an announcement of the current session.
    fn of_a_pipe(test: &str, suite: cpb_cipher_suite, receiver: Receiver) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (member, sender) = if receiver == Receiver::MemberOfTheHost {
            let (group, host) = captured_host_with_members(&mut world, test, &captured, suite, ONE_MEMBER)?;
            (group.members.first().cloned().ok_or("the group has no member")?, host)
        } else {
            let mut group = hosted_group(&mut world, test, suite)?;
            let sender = join(&mut world, test, &captured, &mut group, CAPTURED_NAME)?;
            if receiver == Receiver::HostAfterClosure {
                let cut_off = Participant::Captured(sender.position);
                world.isolated.push(cut_off);
                close_group(&mut world, test, &group)?;
                world.isolated.retain(|isolated| *isolated != cut_off);
                expect_state(&mut world, test, group.host.device, DeviceState::HostAfterClosure)?;
                let call = world.start_session(group.host.device)?;
                step_ok(&world, test, "api.md 3.1", call)?;
                settle_network(&mut world, test)?;
            }
            (group.host, sender)
        };
        leave_room_below(&mut world, &captured, &sender)?;
        let mark = world.mark();
        start_and_pair(&mut world, test, &captured, &sender, &member.reference)?;
        let sent = all_announced(&mut world, &captured, &sender, mark)?;
        Ok(Self { world, captured, receiver: member.device, reference: member.reference, sender, sent })
    }

    /// The host has just bootstrapped the new device, and the captured one of the two has sent no session
    /// announcement: the receiver knows its session from the bootstrapping exchange alone.
    fn of_an_exchange(test: &str, suite: cpb_cipher_suite, receiver: Receiver) -> Result<Self, Failure> {
        if receiver == Receiver::MemberOfTheHost {
            return Ok(Self::of_a_bootstrapped_device(test, suite)?.0);
        }
        let (mut scene, group) = Self::before_a_bootstrapping(test, suite)?;
        let Self { world, captured, sender, .. } = &mut scene;
        bootstrap_captured_device(world, test, captured, &group, sender, CAPTURED_NAME)?;
        Ok(scene)
    }

    /// A core device that the captured host has just bootstrapped, as `of_an_exchange` says, and the group.
    fn of_a_bootstrapped_device(test: &str, suite: cpb_cipher_suite) -> Result<(Self, Group), Failure> {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_group(&mut world, test, &captured, suite)?;
        leave_room_below(&mut world, &captured, &host)?;
        captured.command(&mut world, &host, "start_session", [])?;
        settle_network(&mut world, test)?;
        captured.set(&mut world, &host, "answer_announcements", Value::Bool(false))?;
        let receiver = new_device(&mut world, test, NEW_DEVICE_NAME, suite)?;
        bootstrap_with_captured_code(&mut world, test, &captured, &host, receiver, NEW_DEVICE_NAME.as_bytes())?;
        let reference = world.key_reference_of(receiver)?;
        Ok((Self { world, captured, receiver, reference, sender: host, sent: Vec::new() }, group))
    }

    /// A core host and a captured new device that has not begun to bootstrap and will send no session announcement
    /// by itself.
    fn before_a_bootstrapping(test: &str, suite: cpb_cipher_suite) -> Result<(Self, Group), Failure> {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let group = hosted_group(&mut world, test, suite)?;
        let sender = captured.add(&mut world, CAPTURED_NAME, suite)?;
        leave_room_below(&mut world, &captured, &sender)?;
        captured.set(&mut world, &sender, "answer_announcements", Value::Bool(false))?;
        let (receiver, reference) = (group.host.device, group.host.reference.clone());
        Ok((Self { world, captured, receiver, reference, sender, sent: Vec::new() }, group))
    }

    /// A core host that has the keys of a bootstrapping exchange with the captured new device and no admission
    /// request of it: the device held its bootstrap acknowledgement back.
    fn before_the_request(test: &str, suite: cpb_cipher_suite) -> Result<Self, Failure> {
        let (mut scene, _) = Self::before_a_bootstrapping(test, suite)?;
        let Self { world, captured, sender, .. } = &mut scene;
        captured.set(world, sender, "send_bootstrap_ack", Value::Bool(false))?;
        let mark = world.mark();
        scene.accepts_a_code(test)?;
        settle_network(&mut scene.world, test)?;
        let steps = steps_since(&scene.world, &scene.sender, mark);
        let expected = "a host bootstraps a new device: the device takes its bootstrap packet";
        let is_shown = took_step(&scene.world, &scene.sender, mark, "bootstrapped");
        step(&scene.world, test, "format 8.4, 9.9", expected, &steps, is_shown)?;
        Ok(scene)
    }

    /// The captured new device accepts a code of the core host; what follows is in flight.
    fn accepts_a_code(&mut self, test: &str) -> Result<(), Failure> {
        let Self { world, captured, receiver, sender, .. } = self;
        let (issued, code) = world.issue_bootstrapping_code(*receiver, CODE_VALID_SECONDS, None)?;
        step_ok(world, test, "api.md 7.2, format 8.1", issued)?;
        let fields = [("code", json::hex(&code.code)), ("proposed_name", json::hex(CAPTURED_NAME.as_bytes()))];
        captured.command(world, sender, "accept_code", fields)?;
        Ok(())
    }

    /// Whether the receiver keeps evidence or the reference of a copied key.
    fn copied_key_kept(&self) -> bool {
        COPIED_KEY_RECORDS.into_iter().any(|kind| holds_record(&self.world, self.receiver, kind))
    }

    /// The receiver is given a `SessionAnnouncement` of the current session of the captured device, the one it is to
    /// hold from then on.
    fn is_given_the_current_session(&mut self) -> Result<Taken, Failure> {
        let bytes = self.announcement(Form::ToAll, Session::Current)?;
        self.sent = vec![bytes.clone()];
        self.is_given(bytes)
    }

    /// The receiver is given the announcement `bytes` of the captured device.
    fn is_given(&mut self, bytes: Vec<u8>) -> Result<Taken, Failure> {
        let participant = Participant::Device(self.receiver);
        let mark = self.world.mark();
        let call = self.world.inject(participant, &self.sender.address, bytes)?;
        let sent = sent_kinds(&self.world, self.receiver, mark);
        let checks: Vec<_> = self.world.logs_since(participant, mark).iter().map(|log| log.check).collect();
        let events = event_kinds(&self.world, participant, mark);
        let kept = self.copied_key_kept();
        let observed =
            format!("{:?}; checks {checks:?}; sent {sent:?}; events: {events}; copied key kept {kept}", call.status);
        Ok(Taken { status: call.status, sent, observed })
    }

    /// The different addressed session announcements the receiver sent to the captured device since `mark`: one
    /// that it sent again counts once.
    fn addressed_since(&self, mark: usize) -> usize {
        let sent: BTreeSet<Vec<u8>> = sent_to(&self.world, self.receiver, mark, ADDRESSED, &self.sender.reference)
            .into_iter()
            .map(|envelope| envelope.bytes)
            .collect();
        sent.len()
    }

    /// How often the receiver sent copied key evidence to the captured device since `mark`.
    fn evidence_sent_since(&self, mark: usize) -> usize {
        sent_to(&self.world, self.receiver, mark, EVIDENCE, &self.sender.reference).len()
    }

    /// Records whether the receiver did what the text says. Gives what was observed if not so.
    fn finds(
        &self,
        (test, requirements): (&str, &[&str]),
        section: &str,
        expected: &str,
        (observed, held): (String, bool),
    ) -> Result<Option<String>, Failure> {
        let claim = required(test, requirements, section, expected);
        Ok((record(&self.world, claim, &observed, held)? == Outcome::Failed).then_some(observed))
    }

    /// An announcement signed by the captured device, without a line.
    fn announcement(&mut self, form: Form, session: Session) -> Result<Vec<u8>, Failure> {
        let changes = if session == Session::Lower {
            json::object([("boot_count", Value::Number(LOWER_BOOT_COUNT))])
        } else {
            json::object([])
        };
        let mut fields = vec![("changes", changes), ("fresh_session_key", Value::Bool(session != Session::Current))];
        if form == Form::Addressed {
            fields.push(("peer", json::hex(&self.reference)));
        }
        let Self { world, captured, sender, .. } = self;
        let answer = captured.command(world, sender, "announcement", fields)?;
        alone(world, captured, sender, bytes_of(&answer, "bytes")?)
    }

    /// The receiver discards the announcement by `check` and does nothing else. Gives what was given and what the
    /// receiver did if not so.
    fn discards(
        &mut self,
        (test, requirements): (&str, &[&str]),
        (form, session): (Form, Session),
        check: cpb_check,
        why: &str,
    ) -> Result<Option<String>, Failure> {
        let bytes = self.announcement(form, session)?;
        let expected = format!(
            "{why}: given an announcement without a line ({form:?}, session {session:?}), the device discards it: \
             CPB_STATUS_DISCARDED, the log names {check:?}, nothing sent, stored or reported"
        );
        let claim = discard_claim(test, requirements, "format 7.2, 7.3, 7.5, C.3; api.md A.5", &expected);
        let message = (self.sender.address.as_slice(), bytes);
        let done = done_in_place_of_a_discard(&mut self.world, claim, self.receiver, message, check)?;
        let kept = self.copied_key_kept();
        Ok(done.map(|done| {
            format!("{form:?}, session {session:?}, in place of a discard by {check:?}: {done}; copied key kept {kept}")
        }))
    }

    /// The receiver sends back the announcement it holds for one with a lower boot count, and its log names
    /// `CPB_CHECK_SESSION`. Gives what was given if not so.
    fn sends_back_what_it_holds(
        &mut self,
        test: &str,
        requirements: &[&str],
        form: Form,
    ) -> Result<Option<String>, Failure> {
        let bytes = self.announcement(form, Session::Lower)?;
        let participant = Participant::Device(self.receiver);
        let mark = self.world.mark();
        let claim = required(
            test,
            requirements,
            "format 7.2, 7.3, 7.5, C.3",
            "given an announcement without a line, with a boot count below that of the session it holds, a device \
             sends back the announcement it holds, alone and as it is, with no event, no write and no other change",
        );
        let returned = sends_back(&mut self.world, claim, self.receiver, &self.sender.address, bytes, &self.sent)?;
        let logged: Vec<_> =
            self.world.logs_since(participant, mark).iter().map(|log| (log.status, log.check)).collect();
        let named = logged.contains(&(cpb_status::CPB_STATUS_DISCARDED, cpb_check::CPB_CHECK_SESSION));
        let claim = required(
            test,
            requirements,
            "format 7.5; api.md A.5",
            "the log record of an announcement with a boot count below that of the session the device holds names \
             CPB_CHECK_SESSION",
        );
        let observed = format!("{form:?}: logged {logged:?}");
        let recorded = record(&self.world, claim, &observed, named)?;
        Ok((!returned || recorded == Outcome::Failed).then(|| format!("sent back {returned}; {observed}")))
    }

    /// The receiver takes an announcement with the boot count of the one it took before and another session public
    /// key as copied key evidence. Gives what was observed if not so.
    fn takes_evidence(
        &mut self,
        test: &str,
        requirements: &[&str],
        form: Form,
        keeps_a_record: bool,
    ) -> Result<Option<String>, Failure> {
        let bytes = self.announcement(form, Session::AnotherKey)?;
        let participant = Participant::Device(self.receiver);
        let mark = self.world.mark();
        let call = self.world.inject(participant, &self.sender.address, bytes)?;
        let told = self
            .world
            .events_since(participant, mark)
            .iter()
            .filter(|event| event.kind == cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE)
            .count();
        let refusals: Vec<_> = self
            .world
            .logs_since(participant, mark)
            .iter()
            .filter(|log| log.status == cpb_status::CPB_STATUS_DISCARDED)
            .map(|log| log.check)
            .collect();
        let kept = self.copied_key_kept();
        let claim = required(
            test,
            requirements,
            "format 7.2, 7.3, 7.5, C.3; api.md A.2",
            "given an announcement without a line, with the boot count of the announcement it took before and another \
             session public key, a device takes the two as copied key evidence: CPB_STATUS_OK, one \
             CPB_EVENT_COPIED_KEY_EVIDENCE, and no log record of a discard",
        );
        let observed = format!(
            "{form:?}: {:?}; refusals logged {refusals:?}; copied key kept {kept}; events: {}",
            call.status,
            event_kinds(&self.world, participant, mark)
        );
        let held = call.is_ok() && told == 1 && refusals.is_empty() && (kept || !keeps_a_record);
        Ok((record(&self.world, claim, &observed, held)? == Outcome::Failed).then_some(observed))
    }
}

/// A group member given an announcement of its host, addressed to its session or not, a host given an addressed
/// one of a group member, and a host after the group closure given such a one, each with a boot count below that
/// of the session it holds: each sends back the announcement it holds (format 7.3, 7.5).
///
/// Requirement: F-017
/// Requirement: R-033
/// Requirement: T-013
/// Requirement: T-014
/// Requirement: T-019
/// Requirement: T-020
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_lower_boot_count_brings_back_the_announcement_held() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/announcements_alone.rs::a_lower_boot_count_brings_back_the_announcement_held";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let cases: [(Receiver, &[(Form, &str)]); 3] = [
            (Receiver::MemberOfTheHost, &[(Form::ToAll, "T-013"), (Form::Addressed, "T-014")]),
            (Receiver::Host, &[(Form::Addressed, "T-019")]),
            (Receiver::HostAfterClosure, &[(Form::Addressed, "T-020")]),
        ];
        for (receiver, forms) in cases {
            let mut scene = Scene::of_a_pipe(TEST, suite, receiver)?;
            for (form, row) in forms {
                let requirements: &[&str] =
                    if receiver == Receiver::MemberOfTheHost { &["F-017", "R-033", row] } else { &["R-033", row] };
                let found = scene.sends_back_what_it_holds(TEST, requirements, *form)?;
                failed.extend(found.map(|found| format!("{suite:?}, {receiver:?}: {found}")));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member given an addressed announcement of its host, and a host given one of a group member, with the
/// boot count of the session it holds and another session public key: it takes the two as evidence that the key is
/// copied. A host after the group closure takes no evidence about another device and discards the announcement
/// (format 6.6, 7.3, 7.5).
///
/// Requirement: R-033
/// Requirement: T-014
/// Requirement: T-019
/// Requirement: T-020
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_addressed_announcement_of_another_key_is_evidence() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/announcements_alone.rs::an_addressed_announcement_of_another_key_is_evidence";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for (receiver, row) in [(Receiver::MemberOfTheHost, "T-014"), (Receiver::Host, "T-019")] {
            let mut scene = Scene::of_a_pipe(TEST, suite, receiver)?;
            let found = scene.takes_evidence(TEST, &["R-033", row], Form::Addressed, true)?;
            failed.extend(found.map(|found| format!("{suite:?}, {receiver:?}: {found}")));
        }
        let mut scene = Scene::of_a_pipe(TEST, suite, Receiver::HostAfterClosure)?;
        let found = scene.discards(
            (TEST, &["T-020"]),
            (Form::Addressed, Session::AnotherKey),
            cpb_check::CPB_CHECK_GROUP_CLOSED,
            "after the group closure the host takes copied key evidence only about its own key",
        )?;
        failed.extend(found.map(|found| format!("{suite:?}, host after the group closure: {found}")));
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group member holds the session of another group member and is given announcements of it without a line,
/// addressed to its session or not. It keeps no line of other group members, so it has nothing to check them with:
/// it discards each before it looks at the boot count, and neither sends back what it holds nor takes evidence
/// (format 7.5).
///
/// Requirement: T-013
/// Requirement: T-014
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_member_takes_an_announcement_without_a_line_from_its_host_alone() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/announcements_alone.rs::a_member_takes_an_announcement_without_a_line_from_its_host_alone";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let mut group = group_with_members(&mut world, TEST, suite, ONE_MEMBER)?;
        let sender = join(&mut world, TEST, &captured, &mut group, CAPTURED_NAME)?;
        begin_member_sessions(&mut world, TEST, &group)?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        leave_room_below(&mut world, &captured, &sender)?;
        start_and_pair(&mut world, TEST, &captured, &sender, &member.reference)?;
        let mut scene =
            Scene { world, captured, receiver: member.device, reference: member.reference, sender, sent: Vec::new() };
        for (form, row) in [(Form::ToAll, "T-013"), (Form::Addressed, "T-014")] {
            for session in [Session::Current, Session::Lower, Session::AnotherKey] {
                let found = scene.discards(
                    (TEST, &[row]),
                    (form, session),
                    cpb_check::CPB_CHECK_LINE_NOT_HELD,
                    "a group member holds the session of another group member, not its host",
                )?;
                failed.extend(found.map(|found| format!("{suite:?}: {found}")));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A host has bootstrapped a new device, and neither has taken a session announcement of the other: each knows
/// the session of the other from the bootstrapping exchange. Given an announcement with a lower boot count, or
/// with the same one and another session public key, it has none to send back and none to make evidence of, and
/// discards it. Once a bootstrapped device has taken an announcement of the session of its host, one with the same
/// boot count and another session public key is evidence with it (format 7.3, 7.5, 9.9).
///
/// Requirement: T-012
/// Requirement: T-014
/// Requirement: T-019
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_session_known_from_a_bootstrapping_exchange_is_no_evidence() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/announcements_alone.rs::a_session_known_from_a_bootstrapping_exchange_is_no_evidence";
    const WHY: &str = "a device knows the session of the other side of a bootstrapping exchange from that alone";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut scene = Scene::of_an_exchange(TEST, suite, Receiver::Host)?;
        for session in [Session::Lower, Session::AnotherKey] {
            let given = (Form::Addressed, session);
            let found = scene.discards((TEST, &["T-019"]), given, cpb_check::CPB_CHECK_SESSION, WHY)?;
            failed.extend(found.map(|found| format!("{suite:?}, host: {found}")));
        }
        for (form, row) in [(Form::ToAll, "T-012"), (Form::Addressed, "T-014")] {
            let mut scene = Scene::of_an_exchange(TEST, suite, Receiver::MemberOfTheHost)?;
            let given = [(Form::Addressed, Session::Lower), (form, Session::AnotherKey)];
            for (given, row) in given.into_iter().zip(["T-014", row]) {
                let found = scene.discards((TEST, &[row]), given, cpb_check::CPB_CHECK_SESSION, WHY)?;
                failed.extend(found.map(|found| format!("{suite:?}, bootstrapped device: {found}")));
            }
            let current = scene.announcement(form, Session::Current)?;
            let call = scene.world.inject(Participant::Device(scene.receiver), &scene.sender.address, current)?;
            step_ok(&scene.world, TEST, "format 7.5, C.3", call)?;
            let found = scene.takes_evidence(TEST, &[row], form, false)?;
            failed.extend(found.map(|found| format!("{suite:?}, bootstrapped device: {found}")));
            let role = state_of(&mut scene.world, scene.receiver)?.role;
            if role != cpb_role::CPB_ROLE_NEW_DEVICE {
                failed.push(format!("{suite:?}, bootstrapped device: role {role:?} after the evidence"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A device that a captured host has just bootstrapped and that has made copied key evidence of two announcements
/// of the host: it reported it, sent it to the host once, keeps the key reference alone and is still a bootstrapped
/// device. What it sent does not arrive. Gives the scene, the group and what went another way.
fn holds_the_key_of_its_host_as_copied(
    test: &str,
    suite: cpb_cipher_suite,
) -> Result<(Scene, Group, Vec<String>), Failure> {
    let (mut scene, group) = Scene::of_a_bootstrapped_device(test, suite)?;
    let Taken { status, observed, .. } = scene.is_given_the_current_session()?;
    let expected = "a bootstrapped device takes a SessionAnnouncement of its host";
    step(&scene.world, test, "format 7.5, C.3", expected, &observed, status == cpb_status::CPB_STATUS_OK)?;
    let mark = scene.world.mark();
    let mut failed = Vec::new();
    failed.extend(scene.takes_evidence(test, &["T-012"], Form::ToAll, true)?);
    let sent = scene.evidence_sent_since(mark);
    let kept = COPIED_KEY_RECORDS.map(|kind| holds_record(&scene.world, scene.receiver, kind));
    let role = state_of(&mut scene.world, scene.receiver)?.role;
    let found = scene.finds(
        (test, &["T-012"]),
        "format 7.3, C.1",
        "a bootstrapped device that takes two announcements of its host as copied key evidence does not stop: it sends \
         the evidence to the host once and keeps the key reference and not the evidence",
        (
            format!("role {role:?}; evidence sent {sent} times; (evidence, reference) kept {kept:?}"),
            role == cpb_role::CPB_ROLE_NEW_DEVICE && sent == 1 && kept == [false, true],
        ),
    )?;
    failed.extend(found);
    let _ = scene.world.take_in_flight();
    Ok((scene, group, failed))
}

/// A bootstrapped device keeps the key of its host as copied: it discards every announcement of the host, of the
/// session it held and of a later one, and does not send the evidence again in its own next session (format 7.3).
///
/// Requirement: T-012
/// Requirement: T-014
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_bootstrapped_device_refuses_a_host_whose_key_is_copied() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/announcements_alone.rs::a_bootstrapped_device_refuses_a_host_whose_key_is_copied";
    const WHY: &str = "a bootstrapped device keeps the key of its host as copied";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let (mut scene, _, found) = holds_the_key_of_its_host_as_copied(TEST, suite)?;
        failed.extend(found.into_iter().map(|found| format!("{suite:?}: {found}")));
        for (form, row) in [(Form::ToAll, "T-012"), (Form::Addressed, "T-014")] {
            let given = (form, Session::Current);
            let found = scene.discards((TEST, &[row]), given, cpb_check::CPB_CHECK_COPIED_KEY, WHY)?;
            failed.extend(found.map(|found| format!("{suite:?}, the session it held: {found}")));
        }
        let Scene { world, captured, sender, .. } = &mut scene;
        captured.quietly(world, sender, "start_session", [])?;
        let given = (Form::ToAll, Session::Current);
        let found = scene.discards((TEST, &["T-012"]), given, cpb_check::CPB_CHECK_COPIED_KEY, WHY)?;
        failed.extend(found.map(|found| format!("{suite:?}, a later session: {found}")));
        let mark = scene.world.mark();
        let call = scene.world.start_session(scene.receiver)?;
        step_ok(&scene.world, TEST, "api.md 3.1", call)?;
        settle_network(&mut scene.world, TEST)?;
        let again = scene.evidence_sent_since(mark);
        let found = scene.finds(
            (TEST, &[]),
            "format 7.3",
            "a bootstrapped device that has sent copied key evidence to its host does not send it again in its next \
             session",
            (format!("evidence sent in the next session {again} times"), again == 0),
        )?;
        failed.extend(found.map(|found| format!("{suite:?}: {found}")));
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A bootstrapped device that keeps the key of its host as copied still takes what the group owner signs: an owner
/// key update, a `HostLine` whose `own_line` names it, with which it becomes a group member, and the group closure,
/// with which it stops (format 6.5, 6.6, 7.3, 7.4).
///
/// Requirement: T-003
/// Requirement: T-008
/// Requirement: T-025
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_copied_key_of_the_host_does_not_keep_the_group_owner_out() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/announcements_alone.rs::a_copied_key_of_the_host_does_not_keep_the_group_owner_out";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let (mut scene, group, found) = holds_the_key_of_its_host_as_copied(TEST, suite)?;
        failed.extend(found.into_iter().map(|found| format!("{suite:?}: {found}")));
        let found = takes_an_update_and_the_closure(TEST, &mut scene, &group)?;
        failed.extend(found.into_iter().map(|found| format!("{suite:?}: {found}")));

        let (mut scene, mut group, found) = holds_the_key_of_its_host_as_copied(TEST, suite)?;
        failed.extend(found.into_iter().map(|found| format!("{suite:?}: {found}")));
        let found = takes_a_host_line(TEST, &mut scene, &mut group)?;
        failed.extend(found.map(|found| format!("{suite:?}: {found}")));
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The part of `a_copied_key_of_the_host_does_not_keep_the_group_owner_out` with an owner key update and then the
/// group closure.
fn takes_an_update_and_the_closure(test: &str, scene: &mut Scene, group: &Group) -> Result<Vec<String>, Failure> {
    const HELD: &str = "a bootstrapped device that keeps the key of its host as copied";
    let participant = Participant::Device(scene.receiver);
    let before = state_of(&mut scene.world, scene.receiver)?.epoch;
    let store = group.store.as_ref().ok_or("the group has no key store of its owner")?;
    let update = store.captured.owner_message(&store.keys, "owner_key_update", [("advance", Value::Bool(true))])?;
    let Scene { world, captured, sender, .. } = &mut *scene;
    let messages = Value::Array(vec![json::hex(&update)]);
    captured.command(world, sender, "take_from_owner", [("messages", messages)])?;
    settle_network(world, test)?;
    let mark = world.mark();
    let call = world.inject(participant, &sender.address, update)?;
    settle_network(world, test)?;
    let after = state_of(&mut scene.world, scene.receiver)?;
    let changed = reported_kind(&scene.world, scene.receiver, mark, cpb_event_kind::CPB_EVENT_EPOCH_CHANGED);
    let mut failed = Vec::new();
    let found = scene.finds(
        (test, &["T-008"]),
        "format 6.5, 7.3, C.3",
        &format!("{HELD} takes an owner key update: CPB_EVENT_EPOCH_CHANGED, and it is in the next epoch"),
        (
            format!(
                "{:?}; role {:?}; epoch {before} then {}; events: {}",
                call.status,
                after.role,
                after.epoch,
                event_kinds(&scene.world, participant, mark)
            ),
            call.is_ok()
                && changed
                && after.role == cpb_role::CPB_ROLE_NEW_DEVICE
                && after.epoch == before.saturating_add(1),
        ),
    )?;
    failed.extend(found);
    close_group(&mut scene.world, test, group)?;
    let closed = state_of(&mut scene.world, scene.receiver)?;
    let found = scene.finds(
        (test, &["T-003"]),
        "format 6.6, 7.3, C.3",
        &format!("{HELD} takes the group closure of its epoch and stops with CPB_STOP_GROUP_CLOSED"),
        (
            format!("role {:?}, stop reason {:?}", closed.role, closed.stop_reason),
            closed.role == cpb_role::CPB_ROLE_STOPPED && closed.stop_reason == cpb_stop_reason::CPB_STOP_GROUP_CLOSED,
        ),
    )?;
    failed.extend(found);
    Ok(failed)
}

/// The part of `a_copied_key_of_the_host_does_not_keep_the_group_owner_out` in which the group owner admits the
/// device while nothing reaches it, and anyone brings it the `HostLine` that names it.
fn takes_a_host_line(test: &str, scene: &mut Scene, group: &mut Group) -> Result<Option<String>, Failure> {
    let participant = Participant::Device(scene.receiver);
    let Scene { world, captured, sender, reference, .. } = &mut *scene;
    world.isolated.push(participant);
    approve_held_devices(world, test, group)?;
    world.isolated.retain(|isolated| *isolated != participant);
    let request = [("peer", json::hex(reference)), ("changes", json::object([]))];
    let host_line = bytes_of(&captured.command(world, sender, "host_line", request)?, "bytes")?;
    let mark = world.mark();
    let call = world.inject(participant, &sender.address, host_line)?;
    let accepted = reported_kind(&scene.world, scene.receiver, mark, cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED);
    let role = state_of(&mut scene.world, scene.receiver)?.role;
    let events = event_kinds(&scene.world, participant, mark);
    scene.finds(
        (test, &["T-025"]),
        "format 7.3, 7.4, C.3",
        "a bootstrapped device that keeps the key of its host as copied takes a HostLine whose own_line names it: \
         CPB_EVENT_GROUP_STATE_ACCEPTED, and it is a group member",
        (
            format!("{:?}; role {role:?}; events: {events}", call.status),
            call.is_ok() && accepted && role == cpb_role::CPB_ROLE_MEMBER,
        ),
    )
}

/// A new device announces its session to all devices once its host holds its admission request. The host knows the
/// session from the bootstrapping exchange: it discards an announcement with a lower boot count and one with the
/// same boot count and another session public key. It takes the one of that session, and one with a higher boot
/// count in its place, and has sent one addressed session announcement to each of the two sessions. Once it has taken
/// an announcement from a message it sends that one back for a lower boot count, and takes the two for the same one
/// and another session public key as copied key evidence (format 7.2, 7.3, 7.5, 9.9).
///
/// Requirement: F-017
/// Requirement: R-033
/// Requirement: T-018
/// Requirement: T-019
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_takes_the_announcement_of_a_device_it_bootstrapped() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/announcements_alone.rs::a_host_takes_the_announcement_of_a_device_it_bootstrapped";
    const WHY: &str = "a host knows the session of a new device from the bootstrapping exchange alone";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        for form in [Form::ToAll, Form::Addressed] {
            failed.extend(answers_what_differs_from_the_one_it_took(TEST, suite, form)?);
        }
        // The host makes its announcement to the session with the end of the exchange or in answer to the device.
        let mut scene = Scene::of_an_exchange(TEST, suite, Receiver::Host)?;
        for session in [Session::Lower, Session::AnotherKey] {
            let given = (Form::ToAll, session);
            let found = scene.discards((TEST, &["R-033", "T-018"]), given, cpb_check::CPB_CHECK_SESSION, WHY)?;
            failed.extend(found.map(|found| format!("{suite:?}: {found}")));
        }
        let mut since = START_OF_THE_RUN;
        for which in ["the session of the exchange", "a session with a higher boot count"] {
            let Taken { status, sent, observed } = scene.is_given_the_current_session()?;
            let addressed = scene.addressed_since(since);
            let expected = format!(
                "a host takes a SessionAnnouncement of a new device it bootstrapped, of {which}: CPB_STATUS_OK, \
                 nothing sent but the addressed session announcement of the pipe, which it has made once"
            );
            let observed = format!("{observed}; addressed session announcements made {addressed}");
            let held = status == cpb_status::CPB_STATUS_OK
                && sent.iter().all(|kind| *kind == ADDRESSED)
                && addressed == ONE_FOR_THE_PIPE;
            let section = "format 7.2, 7.5, 9.9, C.3";
            let found = scene.finds((TEST, &["R-033", "T-018"]), section, &expected, (observed, held))?;
            failed.extend(found.map(|found| format!("{suite:?}, {which}: {found}")));
            settle_network(&mut scene.world, TEST)?;
            since = scene.world.mark();
            let Scene { world, captured, sender, .. } = &mut scene;
            captured.quietly(world, sender, "start_session", [])?;
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The part of `a_host_takes_the_announcement_of_a_device_it_bootstrapped` in which the host has taken an
/// announcement from a message and is given ones in `form` that differ from it. Evidence comes last, since the host
/// then keeps the key of the device as copied.
fn answers_what_differs_from_the_one_it_took(
    test: &str,
    suite: cpb_cipher_suite,
    form: Form,
) -> Result<Vec<String>, Failure> {
    let mut failed = Vec::new();
    let mut scene = Scene::of_an_exchange(test, suite, Receiver::Host)?;
    scene.is_given_the_current_session()?;
    settle_network(&mut scene.world, test)?;
    let requirements = ["F-017", "R-033", row_of(form)];
    let found = scene.sends_back_what_it_holds(test, &requirements, form)?;
    failed.extend(found.map(|found| format!("{suite:?}, the session of the exchange, taken: {found}")));
    let Scene { world, captured, sender, .. } = &mut scene;
    captured.quietly(world, sender, "start_session", [])?;
    scene.is_given_the_current_session()?;
    settle_network(&mut scene.world, test)?;
    let found = scene.sends_back_what_it_holds(test, &requirements, form)?;
    failed.extend(found.map(|found| format!("{suite:?}, a later session, taken: {found}")));
    let found = takes_evidence_in_silence(test, &mut scene, form)?;
    failed.extend(found.into_iter().map(|found| format!("{suite:?}, a later session, taken: {found}")));
    Ok(failed)
}

/// The row of format C.3 of an announcement in `form` that a host is given.
const fn row_of(form: Form) -> &'static str {
    match form {
        Form::ToAll => "T-018",
        Form::Addressed => "T-019",
    }
}

/// The host has taken an announcement of a new device from a message: one in `form` with the same boot count and
/// another session public key makes copied key evidence, for which the host sends nothing. Gives what went another
/// way.
fn takes_evidence_in_silence(test: &str, scene: &mut Scene, form: Form) -> Result<Vec<String>, Failure> {
    let requirements = ["R-033", row_of(form)];
    let mark = scene.world.mark();
    let mut failed = Vec::new();
    failed.extend(scene.takes_evidence(test, &requirements, form, true)?);
    let sent = sent_kinds(&scene.world, scene.receiver, mark);
    let found = scene.finds(
        (test, &requirements),
        "format 7.3, C.3",
        "a host that makes copied key evidence about a new device, which no line of its group state names, sends \
         nothing",
        (format!("{form:?}: sent {sent:?}"), sent.is_empty()),
    )?;
    failed.extend(found);
    Ok(failed)
}

/// A new device announces its session to all devices before its host holds its admission request. Before the host
/// has the keys of the bootstrapping exchange it answers as it answers any device outside the group, with a
/// `KeyNotInGroup`. Once it has them it holds no session of the device yet: it takes the first announcement whatever
/// session that names, the next by the rules for a session it took from a message, and sends its addressed session
/// announcement only after it has stored the admission request (format 7.2, 7.3, 7.5, 7.6, 9.9).
///
/// Requirement: F-017
/// Requirement: R-033
/// Requirement: T-018
/// Requirement: T-019
/// Requirement: T-075
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_answers_a_device_it_bootstraps_once_it_holds_the_request() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/announcements_alone.rs::a_host_answers_a_device_it_bootstraps_once_it_holds_the_request";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let (mut scene, _) = Scene::before_a_bootstrapping(TEST, suite)?;
        scene.accepts_a_code(TEST)?;
        let held = deliver_holding(&mut scene.world, |envelope| {
            message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_DEVICE_ANNOUNCEMENT)
        })?;
        if held.is_empty() {
            return Err(Failure::from(format!("{TEST}: the captured device sent no bootstrap device announcement")));
        }
        let Taken { sent, observed, .. } = scene.is_given_the_current_session()?;
        let found = scene.finds(
            (TEST, &["T-018"]),
            "format 7.6, C.3",
            "a host without the keys of a bootstrapping exchange answers a SessionAnnouncement of the new device with \
             one KeyNotInGroup",
            (observed, sent == [cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP]),
        )?;
        failed.extend(found.map(|found| format!("{suite:?}, before the keys: {found}")));

        for form in [Form::ToAll, Form::Addressed] {
            let found = takes_the_first_and_judges_the_next(TEST, suite, form)?;
            failed.extend(found.into_iter().map(|found| format!("{suite:?}, before the request: {found}")));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The part of `a_host_answers_a_device_it_bootstraps_once_it_holds_the_request` in which the host has the keys of
/// the exchange and no admission request. The first announcement in `form` has a lower boot count, and that of the
/// session of the exchange replaces it; in another run it has another session public key.
fn takes_the_first_and_judges_the_next(
    test: &str,
    suite: cpb_cipher_suite,
    form: Form,
) -> Result<Vec<String>, Failure> {
    let mut failed = Vec::new();
    let mut scene = Scene::before_the_request(test, suite)?;
    let lower = scene.announcement(form, Session::Lower)?;
    let taken = scene.is_given(lower)?;
    failed.extend(takes_in_silence(test, &scene, (form, Session::Lower), taken)?);
    let taken = scene.is_given_the_current_session()?;
    failed.extend(takes_in_silence(test, &scene, (Form::ToAll, Session::Current), taken)?);
    failed.extend(scene.sends_back_what_it_holds(test, &["F-017", "R-033", row_of(form)], form)?);
    failed.extend(answers_with_the_request(test, &mut scene)?);

    let mut scene = Scene::before_the_request(test, suite)?;
    let another = scene.announcement(form, Session::AnotherKey)?;
    let taken = scene.is_given(another)?;
    failed.extend(takes_in_silence(test, &scene, (form, Session::AnotherKey), taken)?);
    failed.extend(takes_evidence_in_silence(test, &mut scene, form)?);
    Ok(failed)
}

/// Checks that a host without an admission request took an announcement of the new device it bootstraps, and sent
/// nothing. Gives what was observed if not so.
fn takes_in_silence(
    test: &str,
    scene: &Scene,
    (form, session): (Form, Session),
    taken: Taken,
) -> Result<Option<String>, Failure> {
    let Taken { status, sent, observed } = taken;
    let held = status == cpb_status::CPB_STATUS_OK && sent.is_empty() && !scene.copied_key_kept();
    scene.finds(
        (test, &["R-033", row_of(form)]),
        "format 7.5, 9.9, C.3",
        "a host that has the keys of a bootstrapping exchange and no admission request yet takes an announcement of \
         the new device, the first one whatever session it names and then one with a higher boot count: \
         CPB_STATUS_OK, nothing sent, no copied key evidence",
        (format!("{form:?}, session {session:?}: {observed}"), held),
    )
}

/// The host takes the bootstrap acknowledgement that the captured device held back while its writes wait: it sends
/// its addressed session announcement once the admission request is stored and not before.
fn answers_with_the_request(test: &str, scene: &mut Scene) -> Result<Option<String>, Failure> {
    let host = scene.receiver;
    let content = Content::under("BootstrapAckPacketContent", BOOTSTRAPPING, json::object([]));
    let ack = sealed(&mut scene.world, &scene.captured, &scene.sender, &scene.reference, content)?;
    let mark = scene.world.mark();
    scene.world.store_policy.hold = true;
    let call = scene.world.inject(Participant::Device(host), &scene.sender.address, ack)?;
    let before = scene.addressed_since(mark);
    scene.world.store_policy.hold = false;
    scene.world.answer_held_stores(host)?;
    settle_network(&mut scene.world, test)?;
    let after = scene.addressed_since(mark);
    let is_held = reported_kind(&scene.world, host, mark, cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD);
    let observed = format!(
        "{:?}; admission request held {is_held}; addressed session announcements before it was stored {before}, in all \
         {after}",
        call.status
    );
    scene.finds(
        (test, &["T-018", "T-075"]),
        "format 7.2, 9.9, C.1, C.3",
        "a host that took a SessionAnnouncement of a new device before it held its admission request sends that device \
         one addressed session announcement, after it has stored the admission request",
        (observed, is_held && before == 0 && after == ONE_FOR_THE_PIPE),
    )
}

/// The group owner closes the group while the host holds the admission request of a new device. The host then
/// answers group members alone: it discards the announcements of the new device, whichever session they name (format
/// 6.6, C.3).
///
/// Requirement: T-020
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_after_the_closure_answers_no_device_it_bootstrapped() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/announcements_alone.rs::a_host_after_the_closure_answers_no_device_it_bootstrapped";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let (mut scene, group) = Scene::before_a_bootstrapping(TEST, suite)?;
        let Scene { world, captured, sender, .. } = &mut scene;
        bootstrap_captured_device(world, TEST, captured, &group, sender, CAPTURED_NAME)?;
        let cut_off = Participant::Captured(sender.position);
        world.isolated.push(cut_off);
        close_group(world, TEST, &group)?;
        world.isolated.retain(|isolated| *isolated != cut_off);
        expect_state(world, TEST, group.host.device, DeviceState::HostAfterClosure)?;
        for session in [Session::Lower, Session::AnotherKey, Session::Current] {
            let found = scene.discards(
                (TEST, &["T-020"]),
                (Form::ToAll, session),
                cpb_check::CPB_CHECK_LINE_NOT_HELD,
                "after the group closure a host answers group members alone, and no line names this device",
            )?;
            failed.extend(found.map(|found| format!("{suite:?}: {found}")));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// When the host learns that the key of the device it bootstraps is copied, and whether it can then delete a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Learnt {
    /// While it holds the admission request.
    AfterTheRequest,
    /// The same, but the deletion of the request fails until the host has started again.
    AfterTheRequestThatStays,
    /// Before the bootstrap acknowledgement, which is delivered afterwards.
    BeforeTheAcknowledgement,
}

const TIMES_TO_LEARN: [Learnt; 3] =
    [Learnt::AfterTheRequest, Learnt::AfterTheRequestThatStays, Learnt::BeforeTheAcknowledgement];

/// The admission requests the host holds with the key of the captured device.
fn requests_with_the_key(scene: &mut Scene) -> Result<usize, Failure> {
    let key = scene.sender.key.clone();
    let (_, requests) = scene.world.admission_requests(scene.receiver)?;
    Ok(requests.iter().filter(|request| request.device_key == key).count())
}

/// The device bootstraps again with the copied key: whether the host answers it nothing and names the reason. Gives
/// what was observed too.
fn is_not_bootstrapped(scene: &mut Scene, test: &str) -> Result<(bool, String), Failure> {
    let host = Participant::Device(scene.receiver);
    let mark = scene.world.mark();
    scene.accepts_a_code(test)?;
    settle_network(&mut scene.world, test)?;
    let answers = sent_kinds(&scene.world, scene.receiver, mark)
        .iter()
        .filter(|kind| **kind == cpb_message_kind::CPB_MESSAGE_BOOTSTRAP_HOST_ANNOUNCEMENT)
        .count();
    let checks: Vec<_> = scene.world.logs_since(host, mark).iter().map(|log| log.check).collect();
    let is_bootstrapped = took_step(&scene.world, &scene.sender, mark, "bootstrapped");
    let is_held = reported_kind(&scene.world, scene.receiver, mark, cpb_event_kind::CPB_EVENT_ADMISSION_REQUEST_HELD);
    let is_refused = answers == 0 && !is_bootstrapped && !is_held && checks.contains(&cpb_check::CPB_CHECK_COPIED_KEY);
    let observed = format!(
        "bootstrapping again: answers {answers}, bootstrapped {is_bootstrapped}, admission request held {is_held}, \
         checks {checks:?}"
    );
    Ok((is_refused, observed))
}

/// A host learns that the key of a device it bootstraps is copied, at the time `learnt`; gives the scene.
fn learns_of_the_copy(test: &str, suite: cpb_cipher_suite, learnt: Learnt) -> Result<Scene, Failure> {
    if learnt == Learnt::BeforeTheAcknowledgement {
        let mut scene = Scene::before_the_request(test, suite)?;
        let taken = scene.is_given_the_current_session()?;
        step(&scene.world, test, "format 7.5, 9.9", "the host takes the announcement", &taken.observed, {
            taken.status == cpb_status::CPB_STATUS_OK
        })?;
        scene.takes_evidence(test, &["R-033", "T-018"], Form::ToAll, true)?;
        let content = Content::under("BootstrapAckPacketContent", BOOTSTRAPPING, json::object([]));
        let ack = sealed(&mut scene.world, &scene.captured, &scene.sender, &scene.reference, content)?;
        let _ = scene.world.inject(Participant::Device(scene.receiver), &scene.sender.address, ack)?;
        settle_network(&mut scene.world, test)?;
        return Ok(scene);
    }
    let mut scene = Scene::of_an_exchange(test, suite, Receiver::Host)?;
    let held = requests_with_the_key(&mut scene)?;
    let expected = "the host holds one admission request with the key of the device it bootstrapped";
    step(&scene.world, test, "format 8.5, 9.9", expected, &format!("{held} admission requests"), held == 1)?;
    let _ = scene.is_given_the_current_session()?;
    settle_network(&mut scene.world, test)?;
    if learnt == Learnt::AfterTheRequestThatStays {
        scene.world.kept_at_deletion.push((scene.receiver, cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST));
    }
    scene.takes_evidence(test, &["R-033", "T-018"], Form::ToAll, true)?;
    settle_network(&mut scene.world, test)?;
    Ok(scene)
}

/// A host that takes two announcements of a new device as copied key evidence holds no admission request with that
/// key any more, whether it learns of the copy while it holds the request or before the device acknowledges its
/// bootstrap packet. It is the same after a restart, also if the record of the request could not be deleted before,
/// and it bootstraps no device with that key again (format 7.3, 8.5).
///
/// Requirement: T-018
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_host_holds_no_admission_request_with_a_copied_key() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/announcements_alone.rs::a_host_holds_no_admission_request_with_a_copied_key";
    let mut failed = Vec::new();
    for (suite, learnt) in
        supported_suites(TEST, &mut failed).into_iter().flat_map(|suite| TIMES_TO_LEARN.map(|learnt| (suite, learnt)))
    {
        let mut scene = learns_of_the_copy(TEST, suite, learnt)?;
        let at_once = requests_with_the_key(&mut scene)?;
        let host = scene.receiver;
        if learnt == Learnt::AfterTheRequestThatStays {
            scene.world.lose_power(host)?;
            scene.world.kept_at_deletion.clear();
            let call = scene.world.start_device(host, Start::default())?;
            step_ok(&scene.world, TEST, "api.md 3.1, 5.2", call)?;
            settle_network(&mut scene.world, TEST)?;
        } else {
            restart(&mut scene.world, TEST, host)?;
        }
        let after_a_restart = requests_with_the_key(&mut scene)?;
        let is_recorded = holds_record(&scene.world, host, cpb_record_kind::CPB_RECORD_ADMISSION_REQUEST);
        let (is_refused, observed) = is_not_bootstrapped(&mut scene, TEST)?;
        let observed = format!(
            "{suite:?}, {learnt:?}: admission requests with the key {at_once}, after a restart {after_a_restart}, a \
             record of one {is_recorded}; {observed}"
        );
        let held = at_once == 0 && after_a_restart == 0 && !is_recorded && is_refused;
        failed.extend(scene.finds(
            (TEST, &["T-018"]),
            "format 7.3, 8.5, C.3; api.md 5.2",
            "a host that keeps the key of a new device as copied holds no admission request with it, neither at once \
             nor after a restart, and keeps no record of one; it answers no announcement of a new device with that \
             key, and its log names CPB_CHECK_COPIED_KEY",
            (observed, held),
        )?);
    }
    fail_if_any(TEST, SEED, &failed)
}

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A session announcement that comes without a line, addressed or not, from a device whose session the receiver
//! holds: one with a lower boot count, and one with the same boot count and another session public key (format 7.2,
//! 7.3, 7.5). A group member takes one only from its host. What a receiver knows of a session from a bootstrapping
//! exchange alone is no announcement: it has none to send back and none to make copied key evidence of.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::announcements::{all_announced, alone};
use cpb_conformance::captured::{
    Captured, CapturedDevice, bootstrap_captured_device, bootstrap_with_captured_code, bytes_of, captured_host_group,
    captured_host_with_members, join, start_and_pair, supported_suites,
};
use cpb_conformance::group::{
    begin_member_sessions, event_kinds, group_with_members, hosted_group, new_device, settle_network, state_of, step_ok,
};
use cpb_conformance::json::{self, Value};
use cpb_conformance::manage::close_group;
use cpb_conformance::observe::{holds_record, required};
use cpb_conformance::states::{DeviceState, discard_claim, discards_naming, expect_state, sends_back};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::{Participant, World};
use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_event_kind, cpb_record_kind, cpb_role, cpb_status};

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
    /// The announcements the captured device sent in its current session, each without a line.
    sent: Vec<Vec<u8>>,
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
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (receiver, sender) = if receiver == Receiver::MemberOfTheHost {
            let (_, host) = captured_host_group(&mut world, test, &captured, suite)?;
            leave_room_below(&mut world, &captured, &host)?;
            captured.command(&mut world, &host, "start_session", [])?;
            settle_network(&mut world, test)?;
            captured.set(&mut world, &host, "answer_announcements", Value::Bool(false))?;
            let device = new_device(&mut world, test, NEW_DEVICE_NAME, suite)?;
            bootstrap_with_captured_code(&mut world, test, &captured, &host, device, NEW_DEVICE_NAME.as_bytes())?;
            (device, host)
        } else {
            let group = hosted_group(&mut world, test, suite)?;
            let sender = captured.add(&mut world, CAPTURED_NAME, suite)?;
            leave_room_below(&mut world, &captured, &sender)?;
            captured.set(&mut world, &sender, "answer_announcements", Value::Bool(false))?;
            bootstrap_captured_device(&mut world, test, &captured, &group, &sender, CAPTURED_NAME)?;
            (group.host.device, sender)
        };
        let reference = world.key_reference_of(receiver)?;
        Ok(Self { world, captured, receiver, reference, sender, sent: Vec::new() })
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

    /// The receiver discards the announcement by `check` and does nothing else. Gives what was given if not so.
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
        let held = discards_naming(&mut self.world, claim, self.receiver, &self.sender.address, bytes, check)?;
        Ok((!held).then(|| format!("{form:?}, session {session:?}: not discarded as {check:?} says, or answered")))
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
        let kept = COPIED_KEY_RECORDS.into_iter().any(|kind| holds_record(&self.world, self.receiver, kind));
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

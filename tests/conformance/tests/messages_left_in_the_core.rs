// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Messages that an application takes out of its core late (`cpb_core_poll_transmit`), while what they answer
//! changes. A group member has an answer to the session of another one ready when its host revokes the key of one of
//! the two and lifts that again: the two still come to common keys (format 6.7, 7.2, 7.5). A host has the proof
//! ready that the key of a removed device is absent when the group owner admits that device again: the host sends no
//! such proof any more (format 7.4, 7.6).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::captured::{
    Captured, CapturedDevice, bootstrap_captured_device, bytes_change, bytes_of, captured_host_with_members, is_named,
    join, steps_since, supported_suites, took_step,
};
use cpb_conformance::catalog::remove_member;
use cpb_conformance::full_load::check_common_keys;
use cpb_conformance::group::{Group, Member, approve_held_devices, group_with_members, settle_network, step, step_ok};
use cpb_conformance::json::{self, Value};
use cpb_conformance::observe::{deliver_holding, required};
use cpb_conformance::runs::{member_at, transfer_goes_through};
use cpb_conformance::states::message_kind;
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_check, cpb_cipher_suite, cpb_message_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4C45_4654_5F49_4E5F;
/// The two core group members that answer each other.
const TWO_MEMBERS: usize = 2;
/// The core group member beside the captured device that is removed.
const ONE_MEMBER: usize = 1;
/// The name of the captured device that is removed and admitted again.
const CAPTURED_NAME: &str = "captured member";

/// Whose answer stays in the core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Waiting {
    /// That of the member that takes the announcement of the other's new session.
    AnswerToTheAnnouncement,
    /// That of the member with the new session, to the answer of the other.
    AnswerToTheAnswer,
}

/// Which of the two members has its key revoked for a while.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Revoked {
    /// The one that begins a new session.
    TheAnnouncer,
    /// The other.
    TheOther,
}

/// Whether the application of `device` leaves the messages to send in the core from now on; if not, it takes them.
fn leaves_messages(world: &mut World, device: usize, leaves: bool) -> Result<(), Failure> {
    world.devices.get_mut(device).ok_or("no such device")?.leaves_transmits = leaves;
    if !leaves {
        world.settle(Participant::Device(device))?;
    }
    Ok(())
}

/// The captured host issues its next certificate, which revokes the keys of `revoked` alone, and sends it.
fn certify(
    world: &mut World,
    test: &str,
    (captured, host): (&Captured, &CapturedDevice),
    revoked: &[&Member],
) -> Result<(), Failure> {
    let devices = Value::Array(revoked.iter().map(|member| bytes_change(&member.reference)).collect());
    let changes = json::object([("revoked", json::object([("devices", devices)]))]);
    captured.command(world, host, "certify", [("changes", changes)])?;
    settle_network(world, test)
}

/// One case of a revocation that is lifted while an answer waits; gives what did not hold.
fn revocation_passes(
    test: &str,
    suite: cpb_cipher_suite,
    waiting: Waiting,
    revoked: Revoked,
) -> Result<(World, Vec<String>), Failure> {
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let (group, host) = captured_host_with_members(&mut world, test, &captured, suite, TWO_MEMBERS)?;
    let (announcer, other) = (member_at(&group, 0)?, member_at(&group, 1)?);
    let slow = match waiting {
        Waiting::AnswerToTheAnnouncement => &other,
        Waiting::AnswerToTheAnswer => &announcer,
    };
    if waiting == Waiting::AnswerToTheAnnouncement {
        leaves_messages(&mut world, slow.device, true)?;
    }
    let call = world.start_session(announcer.device)?;
    step_ok(&world, test, "api.md 3.1", call)?;
    // The announcer has a pipe with its host before it is given the answer of the other.
    let from_the_other = |envelope: &Envelope| envelope.from == Participant::Device(other.device);
    let answers = deliver_holding(&mut world, from_the_other)?;
    if waiting == Waiting::AnswerToTheAnswer {
        leaves_messages(&mut world, slow.device, true)?;
    }
    for answer in &answers {
        let _ = world.deliver_to(answer, Participant::Device(announcer.device))?;
    }
    settle_network(&mut world, test)?;
    let revoked = match revoked {
        Revoked::TheAnnouncer => &announcer,
        Revoked::TheOther => &other,
    };
    let host = (&captured, &host);
    certify(&mut world, test, host, &[revoked])?;
    certify(&mut world, test, host, &[])?;
    leaves_messages(&mut world, slow.device, false)?;
    settle_network(&mut world, test)?;
    let mut failed = Vec::new();
    for (sender, receiver, named) in
        [(&announcer, &other, "from the announcer to the other"), (&other, &announcer, "from the other back")]
    {
        let outcome = transfer_goes_through(&mut world, test, "format 6.7, 7.2, 9.5", sender, receiver);
        failed.extend(outcome.err().map(|failure| format!("{named}: {failure:?}")));
    }
    failed.extend(check_common_keys(&mut world, test).err().map(|failure| format!("{failure:?}")));
    Ok((world, failed))
}

/// The host revokes the key of a group member and lifts that again while an answer between that member and another
/// one waits in the core: afterwards the two have common keys, and each takes the packets of the other.
///
/// Requirement: R-105
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_revocation_lifted_while_an_answer_waits_leaves_common_keys() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/messages_left_in_the_core.rs::a_revocation_lifted_while_an_answer_waits_leaves_common_keys";
    let mut failed = Vec::new();
    let suites = supported_suites(TEST, &mut failed);
    for (suite, waiting) in suites.into_iter().flat_map(|suite| {
        [Waiting::AnswerToTheAnnouncement, Waiting::AnswerToTheAnswer].map(|waiting| (suite, waiting))
    }) {
        for revoked in [Revoked::TheAnnouncer, Revoked::TheOther] {
            let shown = format!("{suite:?}, waits {waiting:?}, revoked {revoked:?}");
            let (world, wrong) = revocation_passes(TEST, suite, waiting, revoked)?;
            let claim = required(
                TEST,
                &["R-105"],
                "format 6.7, 7.2, 7.5, 9.5",
                "two group members, one of which takes the answer to the other out of its core only after the host has \
                 revoked the key of one of them and lifted that again, take the transfers of each other",
            );
            let observed = if wrong.is_empty() { shown } else { format!("{shown}: {}", wrong.join("; ")) };
            record(&world, claim, &observed, wrong.is_empty())?;
            if !wrong.is_empty() {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A group whose captured member was removed unheard and has shown the host the group state it holds.
struct Removed {
    world: World,
    captured: Captured,
    group: Group,
    device: CapturedDevice,
    /// The `AnnouncementWithState` of the removed device, which the host has not got yet.
    shown: Vec<u8>,
}

fn removed_unheard(test: &str, suite: cpb_cipher_suite) -> Result<Removed, Failure> {
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let mut group = group_with_members(&mut world, test, suite, ONE_MEMBER)?;
    let device = join(&mut world, test, &captured, &mut group, CAPTURED_NAME)?;
    let member = group.captured.first().cloned().ok_or("the group has no captured member")?;
    let participant = Participant::Captured(device.position);
    world.isolated.push(participant);
    remove_member(&mut world, test, &mut group, &member)?;
    world.isolated.retain(|isolated| *isolated != participant);
    let _ = world.take_in_flight();
    let host = Participant::Device(group.host.device);
    let mark = world.mark();
    captured.command(&mut world, &device, "start_session", [])?;
    settle_network(&mut world, test)?;
    let told = world
        .sent_since(host, mark)
        .into_iter()
        .filter(|envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_KEY_NOT_IN_GROUP))
        .count();
    step(
        &world,
        test,
        "format 7.6",
        "the host answers the session announcement of a device that its latest group state does not name with one \
         KeyNotInGroup",
        &format!("{told} messages of that kind"),
        told == 1,
    )?;
    let shown = captured.command(&mut world, &device, "announcement_with_state", [])?;
    let shown = bytes_of(&shown, "bytes")?;
    Ok(Removed { world, captured, group, device, shown })
}

impl Removed {
    /// The device is admitted again with the same key while the answer to its `AnnouncementWithState` waits in the
    /// host; gives what the host sent of the kind `HostLine` since then without a line of the receiver, and whether
    /// the device is a group member at the end, with its steps.
    fn is_admitted_again(&mut self, test: &str) -> Result<(usize, bool, String), Failure> {
        let Self { world, captured, group, device, shown } = self;
        bootstrap_captured_device(world, test, captured, group, device, CAPTURED_NAME)?;
        let host = group.host.device;
        let participant = Participant::Device(host);
        leaves_messages(world, host, true)?;
        let mark = world.mark();
        let call = world.inject(participant, &device.address, shown.clone())?;
        let checks: Vec<_> = world
            .logs_since(participant, mark)
            .iter()
            .filter(|log| log.status == cpb_status::CPB_STATUS_DISCARDED)
            .map(|log| log.check)
            .collect();
        step(
            world,
            test,
            "format 7.6",
            "the host takes the AnnouncementWithState of a device that its latest group state does not name",
            &format!("{:?}, refusals logged {checks:?}", call.status),
            call.is_ok() && checks.is_empty() && !checks.contains(&cpb_check::CPB_CHECK_ONCE),
        )?;
        approve_held_devices(world, test, group)?;
        leaves_messages(world, host, false)?;
        settle_network(world, test)?;
        let lines: Vec<Vec<u8>> = world
            .sent_since(participant, mark)
            .into_iter()
            .filter(|envelope| message_kind(&envelope.bytes) == Some(cpb_message_kind::CPB_MESSAGE_HOST_LINE))
            .map(|envelope| envelope.bytes.clone())
            .collect();
        let mut without_a_line = 0_usize;
        for bytes in lines {
            let line = captured.read(world, device, &bytes)?;
            let names_the_receiver =
                matches!(line.value.get("own_line"), Some(Value::Array(own_line)) if !own_line.is_empty());
            without_a_line = without_a_line.saturating_add(usize::from(!names_the_receiver));
        }
        let is_member = took_step(world, device, mark, "certificate_taken") && is_named(captured, world, device)?;
        Ok((without_a_line, is_member, steps_since(world, device, mark)))
    }
}

/// The host has taken the `AnnouncementWithState` of a removed device and not yet given the answer, which proves the
/// key absent, when the group owner admits the device again under the same key. The host then sends no such answer,
/// and no call returns `CPB_STATUS_INTERNAL`; the device is a group member.
///
/// Requirement: T-033
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_device_admitted_again_gets_no_proof_that_it_is_absent() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/messages_left_in_the_core.rs::a_device_admitted_again_gets_no_proof_that_it_is_absent";
    let mut failed = Vec::new();
    for suite in supported_suites(TEST, &mut failed) {
        let mut removed = removed_unheard(TEST, suite)?;
        let found = removed.is_admitted_again(TEST);
        let (observed, held) = match found {
            Ok((without_a_line, is_member, steps)) => (
                format!(
                    "{suite:?}: HostLine without a line of its receiver {without_a_line}, group member {is_member}; \
                     the device: {steps}"
                ),
                without_a_line == 0 && is_member,
            ),
            Err(failure) => (format!("{suite:?}: {failure:?}"), false),
        };
        let claim = required(
            TEST,
            &["T-033"],
            "format 7.4, 7.6, 9.7; api.md 2.7",
            "a host that takes a group state naming a key sends no HostLine that proves this key absent, also where \
             it owed one from before; the device that is admitted again takes the group state that names it and the \
             certificate",
        );
        record(&removed.world, claim, &observed, held)?;
        if !held {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

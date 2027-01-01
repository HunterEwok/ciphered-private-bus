// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The record that the group owner removed the device could not be written, and the device then takes what the host
//! sent it before that removal. Only a later group state than the one that removed the device, the next epoch or a stop
//! makes the request needless (api.md 5.2): neither the group state the device holds, with its names and its
//! certificate, nor one between the two does, so the core asks for the record again and the device stops as removed
//! (format 7.4, 7.6).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::announcements::is_announcement;
use cpb_conformance::catalog::remove_member;
use cpb_conformance::failed_requests::came_again;
use cpb_conformance::group::{Group, Member, event_kinds, group_with_members, settle_network, state_of, step, step_ok};
use cpb_conformance::manage::{Change, approve};
use cpb_conformance::observe::{deliver_holding, required, supported_suites};
use cpb_conformance::states::{message_kind, stays_stopped};
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::interface::Destination;
use cpb_simulator::world::{RecordFault, StoreFault};
use cpb_simulator::{Envelope, Participant, World};
use cpb_sys::{cpb_cipher_suite, cpb_message_kind, cpb_record_kind, cpb_role, cpb_stop_reason};

/// The seed of every run in this file.
const SEED: u64 = 0x5245_4D4F_5645_4421;
/// Group members besides the host, before one is removed.
const TWO_MEMBERS: usize = 2;
/// The group name in the last group state that names the device.
const NEXT_GROUP_NAME: &[u8] = b"the last one that names it";
const PACKET: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_PACKET;
const HOST_LINE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_HOST_LINE;

/// What the removed device is given between the write that fails and the time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Between {
    Nothing,
    /// Of the group state it holds: the certificate and the group state with its names.
    TheGroupStateItHolds,
    /// The `HostLine` of the group state after the one it holds and before the one without it, and its certificate.
    TheGroupStateBeforeTheRemoval,
}

/// A group whose owner removed a member that has not heard of it.
struct Removal {
    world: World,
    group: Group,
    removed: Member,
    /// What the member announced its session with.
    announced: Vec<Envelope>,
    /// The messages of the host for the member that were kept back, in the order it sent them.
    kept_back: Vec<Envelope>,
}

impl Removal {
    /// The member misses a group state and begins a session, in which the host gives it that group state: all the
    /// messages `between` names are kept back.
    fn new(test: &str, suite: cpb_cipher_suite, between: Between) -> Result<Self, Failure> {
        let mut world = World::new(SEED);
        let mut group = group_with_members(&mut world, test, suite, TWO_MEMBERS)?;
        let removed = group.members.first().cloned().ok_or("the group has no member")?;
        let (host, member) = (Participant::Device(group.host.device), Participant::Device(removed.device));
        world.isolated.push(member);
        approve(&mut world, test, &group, &[Change::GroupName(NEXT_GROUP_NAME)])?;
        world.isolated.retain(|isolated| *isolated != member);
        let mark = world.mark();
        let call = world.start_session(removed.device)?;
        step_ok(&world, test, "api.md 3.1, format 7.1", call)?;
        let sent = world.sent_since(member, mark).into_iter();
        let announced = sent.filter(|envelope| is_announcement(envelope)).cloned().collect();
        let keeps_lines = between == Between::TheGroupStateBeforeTheRemoval;
        let kept_back = deliver_holding(&mut world, |envelope| {
            let kind = message_kind(&envelope.bytes);
            let is_to_the_member = matches!(&envelope.destination, Destination::Device { key_reference, .. }
                if *key_reference == removed.reference);
            let is_of_the_kinds = kind == Some(PACKET) || (keeps_lines && kind == Some(HOST_LINE));
            envelope.from == host && is_to_the_member && is_of_the_kinds
        })?;
        world.isolated.push(member);
        remove_member(&mut world, test, &mut group, &removed)?;
        world.isolated.retain(|isolated| *isolated != member);
        Ok(Self { world, group, removed, announced, kept_back })
    }

    fn give(&mut self, device: usize, messages: &[Envelope]) -> Result<(), Failure> {
        for envelope in messages {
            let _ = self.world.inject(Participant::Device(device), &envelope.from_address, envelope.bytes.clone())?;
        }
        Ok(())
    }

    /// The host is given the announcement of the member again and tells it of its removal (format 7.6): the core asks
    /// to write the record of it, which fails.
    fn is_not_written(&mut self, test: &str) -> Result<(), Failure> {
        let device = self.removed.device;
        self.world.planned_record_fault = Some(RecordFault {
            devices: vec![device],
            kind: cpb_record_kind::CPB_RECORD_REMOVED,
            is_deletion: false,
            fault: StoreFault::Fails,
        });
        let announced = self.announced.clone();
        self.give(self.group.host.device, &announced)?;
        settle_network(&mut self.world, test)?;
        let role = state_of(&mut self.world, device)?.role;
        step(
            &self.world,
            test,
            "format 7.6, api.md 5.2",
            "the removed device asks to write CPB_RECORD_REMOVED and stays what it was while that fails",
            &format!("the request that failed: {:?}, role {role:?}", self.world.met_fault),
            self.world.met_fault.is_some() && role == cpb_role::CPB_ROLE_MEMBER,
        )
    }

    fn is_stopped_as_removed(&mut self) -> Result<bool, Failure> {
        let state = state_of(&mut self.world, self.removed.device)?;
        Ok(state.role == cpb_role::CPB_ROLE_STOPPED && state.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED)
    }
}

/// One case; gives the world, what was seen and whether it was right.
fn removal_waits(test: &str, suite: cpb_cipher_suite, between: Between) -> Result<(World, String, bool), Failure> {
    let mut scene = Removal::new(test, suite, between)?;
    let device = scene.removed.device;
    scene.is_not_written(test)?;
    let mark = scene.world.mark();
    if between != Between::Nothing {
        let kept_back = scene.kept_back.clone();
        scene.give(device, &kept_back)?;
    }
    let meanwhile = event_kinds(&scene.world, Participant::Device(device), mark);
    let again = came_again(&mut scene.world)?.ok_or("no request failed")?;
    settle_network(&mut scene.world, test)?;
    let is_stopped = scene.is_stopped_as_removed()?;
    if is_stopped {
        stays_stopped(&mut scene.world, test, device, cpb_stop_reason::CPB_STOP_REMOVED)?;
    }
    let observed = format!(
        "suite {:#06x}, given {between:?}, {} messages, events {meanwhile}: {}; stopped as removed {is_stopped}",
        suite.0,
        scene.kept_back.len(),
        again.observed
    );
    Ok((scene.world, observed, again.came && is_stopped))
}

#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_removal_that_was_not_written_is_asked_for_again_whatever_came_from_before_it() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/removal_asked_again.rs::a_removal_that_was_not_written_is_asked_for_again_whatever_came_from_before_it";
    let claim = required(
        TEST,
        &[],
        "api.md 5.2; format 7.4, 7.6",
        "the core asks again for CPB_RECORD_REMOVED that could not be written, at the next cpb_core_handle_timeout at \
         the latest, also after the device took the certificate and the names of the group state it holds or a group \
         state before the one that removed it; written, the device stops with CPB_STOP_REMOVED, also after a restart",
    );
    let mut failed = Vec::new();
    for suite in supported_suites() {
        for between in [Between::Nothing, Between::TheGroupStateItHolds, Between::TheGroupStateBeforeTheRemoval] {
            let (world, observed, held) = removal_waits(TEST, suite, between)?;
            record(&world, claim, &observed, held)?;
            if !held {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

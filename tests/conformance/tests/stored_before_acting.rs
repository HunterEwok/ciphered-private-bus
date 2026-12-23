// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a device takes it writes before it acts on it or passes it on (api.md 5.2): a group state, a
//! group state certificate, the evidence of a copied key, the removal of the device, the group
//! closure, an owner key update, what the group owner approved on the host and its group copy, the Group
//! and the group state shown in bootstrapping. The power that fails at any write of such a step,
//! whatever the write left, keeps the device from none of them: started again from the records it has,
//! it ends where the step leads. So it does after a write the application could not make.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{remove_member, rename_group};
use cpb_conformance::group::{
    CODE_VALID_SECONDS, Group, begin_member_sessions, group_with_members, hosted_group, new_device,
    next_group_state_in_flight, settle_network, state_of, step_ok, tell_of_the_removal_again,
};
use cpb_conformance::manage::{close_group_in_flight, update_owner_key_in_flight};
use cpb_conformance::observe::{
    STATE_REQUEST_LENGTH, confirm_all_but, confirm_first, confirm_the_others, holds_record, names_kind, reported_kind,
};
use cpb_conformance::states::{message_kind, waits_for_the_write};
use cpb_conformance::{Claim, Failure, Strength, fail_if_any, life_cycle_suite, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::AfterPowerLoss;
use cpb_simulator::{Envelope, Participant, Start, World};
use cpb_sys::{
    cpb_event_kind, cpb_log_level, cpb_message_kind, cpb_record_kind, cpb_role, cpb_status, cpb_stop_reason,
};

/// The seed of every run in this file.
const SEED: u64 = 0x5354_4f52_4544;
/// More writes than any step here asks of one device.
const MOST_WRITES: usize = 32;
/// The display name a new device proposes.
const PROPOSED_NAME: &[u8] = b"new device";
/// The group name of the group state after the one the power failed in.
const NEXT_GROUP_NAME: &[u8] = b"renamed after the power failed";
/// `StorePolicy::failure_one_in` under which every write fails, and that under which none does.
const EVERY_WRITE: u64 = 1;
const NO_WRITE: u64 = 0;
/// What a write left unconfirmed may have come to when the power failed (api.md 5.2).
const LEFT: [AfterPowerLoss; 2] = [AfterPowerLoss::Old, AfterPowerLoss::New];

/// One step of a device that asks it to write records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// A new device takes the bootstrap packet.
    Bootstrapping,
    /// A group member takes a newer group state.
    GroupState,
    /// A group member takes the group state certificate that suspends it.
    Certificate,
    /// A device the group state no longer names learns of its removal.
    Removal,
    /// A group member takes the group closure.
    Closure,
    /// A group member finds that the key of another is copied.
    CopiedKey,
    /// The host takes the next group state it hosts.
    HostedGroupState,
    /// The host takes an owner key update.
    HostedOwnerKeyUpdate,
    /// The host takes the group closure.
    HostedClosure,
}

impl Step {
    const ALL: [Self; 9] = [
        Self::Bootstrapping,
        Self::GroupState,
        Self::Certificate,
        Self::Removal,
        Self::Closure,
        Self::CopiedKey,
        Self::HostedGroupState,
        Self::HostedOwnerKeyUpdate,
        Self::HostedClosure,
    ];

    /// The group members beside the host.
    const fn members(self) -> usize {
        match self {
            Self::Bootstrapping | Self::HostedGroupState | Self::HostedOwnerKeyUpdate | Self::HostedClosure => 0,
            Self::GroupState | Self::Certificate | Self::Removal | Self::Closure => 1,
            Self::CopiedKey => 2,
        }
    }

    /// The records the step hangs on.
    const fn records(self) -> &'static [cpb_record_kind] {
        match self {
            Self::Bootstrapping => &[cpb_record_kind::CPB_RECORD_GROUP, cpb_record_kind::CPB_RECORD_SHOWN_GROUP_STATE],
            Self::GroupState => &[cpb_record_kind::CPB_RECORD_GROUP_STATE],
            Self::Certificate => &[cpb_record_kind::CPB_RECORD_CERTIFICATE_NUMBER],
            Self::Removal => &[cpb_record_kind::CPB_RECORD_REMOVED],
            Self::Closure | Self::HostedClosure => &[cpb_record_kind::CPB_RECORD_GROUP_CLOSURE],
            Self::CopiedKey => &[cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE],
            Self::HostedGroupState => &[
                cpb_record_kind::CPB_RECORD_APPROVED_CHANGE,
                cpb_record_kind::CPB_RECORD_GROUP_COPY,
                cpb_record_kind::CPB_RECORD_FULL_GROUP_STATE,
            ],
            Self::HostedOwnerKeyUpdate => &[
                cpb_record_kind::CPB_RECORD_APPROVED_CHANGE,
                cpb_record_kind::CPB_RECORD_GROUP_COPY,
                cpb_record_kind::CPB_RECORD_OWNER_KEY_UPDATE,
                cpb_record_kind::CPB_RECORD_GROUP,
            ],
        }
    }

    /// The event with which the device tells the application of the step.
    const fn event(self) -> cpb_event_kind {
        match self {
            Self::Bootstrapping => cpb_event_kind::CPB_EVENT_BOOTSTRAPPED,
            Self::GroupState | Self::HostedGroupState => cpb_event_kind::CPB_EVENT_GROUP_STATE_ACCEPTED,
            Self::Certificate => cpb_event_kind::CPB_EVENT_SUSPENSION_CHANGED,
            Self::Removal | Self::Closure => cpb_event_kind::CPB_EVENT_STOPPED,
            Self::CopiedKey => cpb_event_kind::CPB_EVENT_COPIED_KEY_EVIDENCE,
            Self::HostedOwnerKeyUpdate => cpb_event_kind::CPB_EVENT_EPOCH_CHANGED,
            Self::HostedClosure => cpb_event_kind::CPB_EVENT_GROUP_CLOSED,
        }
    }

    /// Whether this message of the device hangs on the records of the step. The device announces a
    /// session of its own in the steps that begin one, or answers the announcement of the host or of
    /// the other member, and asks its host for a group state it does not hold yet: those say nothing
    /// of what it took.
    fn sends(self, sent: &Envelope) -> bool {
        let Some(kind) = message_kind(&sent.bytes) else {
            return true;
        };
        match self {
            Self::GroupState => sent.bytes.len() != STATE_REQUEST_LENGTH,
            Self::Closure => kind == cpb_message_kind::CPB_MESSAGE_GROUP_CLOSURE,
            Self::Bootstrapping => kind == cpb_message_kind::CPB_MESSAGE_PACKET,
            Self::Removal | Self::CopiedKey => {
                kind == cpb_message_kind::CPB_MESSAGE_PACKET
                    || kind == cpb_message_kind::CPB_MESSAGE_COPIED_KEY_EVIDENCE
            }
            _ => true,
        }
    }
}

/// A world in which `step` is about to happen to `device`.
struct Ready {
    world: World,
    group: Group,
    device: usize,
    /// The number of the group state the group holds before the step.
    number: u32,
    /// The bootstrapping code of the new device.
    code: Vec<u8>,
}

fn ready_for(test: &str, step: Step) -> Result<Ready, Failure> {
    let suite = life_cycle_suite();
    let mut world = World::new(SEED);
    let mut group = match step.members() {
        0 => hosted_group(&mut world, test, suite)?,
        members => group_with_members(&mut world, test, suite, members)?,
    };
    begin_member_sessions(&mut world, test, &group)?;
    let number = state_of(&mut world, group.host.device)?.group_state_number;
    let first = group.members.first().cloned();
    let mut device = first.as_ref().map_or(group.host.device, |member| member.device);
    let mut code = Vec::new();
    match step {
        Step::Bootstrapping => {
            device = new_device(&mut world, test, "new device", suite)?;
            let (call, issued) = world.issue_bootstrapping_code(group.host.device, CODE_VALID_SECONDS, None)?;
            step_ok(&world, test, "api.md 7.2, format 8.1", call)?;
            code = issued.code;
        }
        Step::Removal => {
            let member = first.ok_or("the group has no member")?;
            remove_member(&mut world, test, &mut group, &member)?;
        }
        Step::CopiedKey => {
            let copied = group.members.get(1).ok_or("the group has no second member")?.device;
            let older = world.devices.get(copied).ok_or("no such device")?.store.clone();
            let call = world.start_session(copied)?;
            step_ok(&world, test, "api.md 3.1", call)?;
            settle_network(&mut world, test)?;
            world.devices.get_mut(copied).ok_or("no such device")?.power_off();
            world.restore_records(copied, &older)?;
        }
        _ => {}
    }
    Ok(Ready { world, group, device, number, code })
}

/// Begins the step, with every write held; the messages stay in flight.
fn begin(ready: &mut Ready, test: &str, step: Step) -> Result<(), Failure> {
    let Ready { world, group, device, code, .. } = ready;
    world.store_policy.hold = true;
    let call = match step {
        Step::Bootstrapping => world.start_bootstrapping(*device, code, PROPOSED_NAME)?,
        Step::GroupState | Step::HostedGroupState => return next_group_state_in_flight(world, test, group),
        Step::Certificate => {
            let member = group.members.first().ok_or("the group has no member")?;
            world.suspend_member(group.host.device, &member.reference)?
        }
        Step::Removal => world.start_session(*device)?,
        Step::Closure | Step::HostedClosure => return close_group_in_flight(world, test, group),
        Step::CopiedKey => {
            let copied = group.members.get(1).ok_or("the group has no second member")?.device;
            world.start_device(copied, Start::default())?
        }
        Step::HostedOwnerKeyUpdate => return update_owner_key_in_flight(world, test, group),
    };
    step_ok(world, test, "api.md 3.1, 7, 8", call)
}

/// Each step waits for each record it hangs on: while every other write is confirmed and that one is
/// not, the device reports no event of the step and sends nothing that depends on it; once it is
/// confirmed, the device reports the event.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_step_waits_for_each_record_it_hangs_on() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/stored_before_acting.rs::a_step_waits_for_each_record_it_hangs_on";
    let mut failed = Vec::new();
    for step in Step::ALL {
        for kind in step.records() {
            let mut ready = ready_for(TEST, step)?;
            let mark = ready.world.mark();
            begin(&mut ready, TEST, step)?;
            let Ready { mut world, device, .. } = ready;
            let waited =
                waits_for_the_write(&mut world, TEST, (device, mark), (*kind, step.event()), |sent| step.sends(sent));
            if let Err(failure) = waited {
                failed.push(format!("{step:?}, {kind:?}: {failure:?}"));
                continue;
            }
            world.store_policy.hold = false;
            world.answer_held_stores(device)?;
            settle_network(&mut world, TEST)?;
            let claim = Claim {
                test: TEST,
                requirements: &[],
                section: "api.md 5.2, A.2",
                expected: "once the application confirms the write the device goes on and reports the event of the step",
                strength: Strength::Required,
            };
            let held = reported_kind(&world, device, mark, step.event());
            if record(&world, claim, &format!("{step:?}: {:?} reported: {held}", step.event()), held)?
                == Outcome::Failed
            {
                failed.push(format!("{step:?}, {kind:?}: no event after the write"));
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Whether the device, started again after the power failed in the step, ends where the step leads:
/// what it did not keep the others give it again, or, where nobody does, the step can be made again.
fn ends_where_the_step_leads(ready: &mut Ready, test: &str, step: Step, kept: bool) -> Result<bool, Failure> {
    let Ready { world, group, device, number, .. } = ready;
    let state = state_of(world, *device)?;
    let next = number.saturating_add(1);
    Ok(match step {
        Step::Bootstrapping if state.role == cpb_role::CPB_ROLE_OUTSIDE => {
            let (call, issued) = world.issue_bootstrapping_code(group.host.device, CODE_VALID_SECONDS, None)?;
            step_ok(world, test, "api.md 7.2, format 8.1", call)?;
            let mark = world.mark();
            let call = world.start_bootstrapping(*device, &issued.code, PROPOSED_NAME)?;
            step_ok(world, test, "api.md 7.2, format 8.2", call)?;
            settle_network(world, test)?;
            reported_kind(world, *device, mark, step.event())
        }
        Step::Bootstrapping => state.role == cpb_role::CPB_ROLE_NEW_DEVICE,
        Step::GroupState => state.role == cpb_role::CPB_ROLE_MEMBER && state.ready && state.group_state_number == next,
        Step::Certificate => state.role == cpb_role::CPB_ROLE_MEMBER && state.suspended,
        Step::Removal => {
            if state.role != cpb_role::CPB_ROLE_STOPPED {
                tell_of_the_removal_again(world, test, group.host.device, *device)?;
            }
            state_of(world, *device)?.stop_reason == cpb_stop_reason::CPB_STOP_REMOVED
        }
        Step::Closure => state.stop_reason == cpb_stop_reason::CPB_STOP_GROUP_CLOSED,
        // Evidence that was lost with the session it is composed from is made again only when the copy
        // shows itself again; evidence that was written goes to the host.
        Step::CopiedKey => !kept || holds_record(world, *device, cpb_record_kind::CPB_RECORD_COPIED_KEY_REFERENCE),
        // Of an approval that was not stored nothing is left, and the next one takes its number (format 11.3).
        Step::HostedGroupState => {
            let hosted = state.role == cpb_role::CPB_ROLE_HOST && (*number..=next).contains(&state.group_state_number);
            rename_group(world, test, group, NEXT_GROUP_NAME)?;
            let after = state_of(world, *device)?;
            hosted && after.ready && after.group_state_number > state.group_state_number
        }
        Step::HostedOwnerKeyUpdate => state.role == cpb_role::CPB_ROLE_HOST && state.ready,
        Step::HostedClosure => [cpb_role::CPB_ROLE_HOST, cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE].contains(&state.role),
    })
}

/// Records whether the device asked for a write in `step`: without one the power fails at none.
fn asked_for_a_write(world: &World, test: &str, step: Step, asked: bool) -> Result<Outcome, Failure> {
    let claim = Claim {
        test,
        requirements: &[],
        section: "api.md 5.2",
        expected: "a device that takes the step asks the application to write a record",
        strength: Strength::Required,
    };
    record(world, claim, &format!("{step:?}: asked for a write: {asked}"), asked)
}

/// The power fails at each write of each step in turn: the writes before it are confirmed, those left
/// are lost, or are written with the core never told. The device starts again from the records it has
/// and ends where the step leads.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_power_may_fail_at_any_write_of_a_step() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/stored_before_acting.rs::the_power_may_fail_at_any_write_of_a_step";
    let mut failed = Vec::new();
    for (step, left) in Step::ALL.into_iter().flat_map(|step| LEFT.map(|left| (step, left))) {
        for count in 0..MOST_WRITES {
            let mut ready = ready_for(TEST, step)?;
            begin(&mut ready, TEST, step)?;
            let device = ready.device;
            let world = &mut ready.world;
            let asks_for_another = confirm_first(world, device, count)?;
            if count == 0 && asked_for_a_write(world, TEST, step, asks_for_another)? == Outcome::Failed {
                failed.push(format!("{step:?}: the device asked for no write"));
            }
            if !asks_for_another {
                break;
            }
            world.lose_power_choosing(device, |_| left)?;
            let kept = holds_record(world, device, cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE);
            world.store_policy.hold = false;
            confirm_the_others(world, device)?;
            let call = world.start_device(device, Start::default())?;
            // A device that kept the record that stops it is started, and begins no session.
            let stopped = state_of(world, device)?.role == cpb_role::CPB_ROLE_STOPPED;
            let started = call.is_ok() || (stopped && call.status == cpb_status::CPB_STATUS_STOPPED);
            settle_network(world, TEST)?;
            let held = started && ends_where_the_step_leads(&mut ready, TEST, step, kept)?;
            let claim = Claim {
                test: TEST,
                requirements: &[],
                section: "api.md 3.1, 5.2; format C.3 startup",
                expected: "a device whose power fails at a write starts again from the records it has, old or new, \
                           with CPB_STATUS_OK, or CPB_STATUS_STOPPED where it kept the record that stops it, and \
                           ends where the step leads",
                strength: Strength::Required,
            };
            let state = state_of(&mut ready.world, device)?;
            let observed = format!(
                "{step:?}, {count} writes confirmed, the rest {left:?}: start {:?}; role {:?}, ready {}, epoch {}, \
                 group state {}, stop reason {:?}",
                call.status, state.role, state.ready, state.epoch, state.group_state_number, state.stop_reason
            );
            if record(&ready.world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// Tells `device` that the write of `kind` it waits for failed, with every other write held; gives
/// what the device made of it: whether it logged the failure as a warning with the code of the
/// platform, and whether its last error stayed as it was.
fn fail_the_write(world: &mut World, device: usize, kind: cpb_record_kind) -> Result<(bool, bool), Failure> {
    let code = world.store_policy.underlying_code;
    let (_, before) = world.devices.get_mut(device).ok_or("no such device")?.last_error()?;
    let mark = world.mark();
    world.store_policy.failure_one_in = EVERY_WRITE;
    world.answer_picked_stores(device, |pending| names_kind(pending, kind))?;
    world.store_policy.failure_one_in = NO_WRITE;
    let warned = world.logs_since(Participant::Device(device), mark).iter().any(|log| {
        log.level == cpb_log_level::CPB_LOG_WARNING
            && log.status == cpb_status::CPB_STATUS_STORAGE_FAILED
            && log.underlying_code == code
    });
    let (_, after) = world.devices.get_mut(device).ok_or("no such device")?.last_error()?;
    Ok((warned, before == after))
}

/// The application cannot make one write a step hangs on: it confirms it with
/// `CPB_STATUS_STORAGE_FAILED`, the device logs a warning with the code of the platform, and its last
/// error stays as it was; a group state certificate whose number it could not keep it does not take.
/// Started again from the records it has, the device ends where the step leads (api.md 5.2, 9.2).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_step_whose_write_failed_can_be_made_again() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/stored_before_acting.rs::a_step_whose_write_failed_can_be_made_again";
    let mut failed = Vec::new();
    for step in Step::ALL {
        for kind in step.records() {
            let mut ready = ready_for(TEST, step)?;
            let mark = ready.world.mark();
            begin(&mut ready, TEST, step)?;
            let device = ready.device;
            let world = &mut ready.world;
            let asked = confirm_all_but(world, device, *kind)?;
            let (warned, same_error) = fail_the_write(world, device, *kind)?;
            let untaken = step != Step::Certificate || !reported_kind(world, device, mark, step.event());
            world.store_policy.hold = false;
            world.answer_held_stores(device)?;
            settle_network(world, TEST)?;
            world.lose_power(device)?;
            let kept = holds_record(world, device, cpb_record_kind::CPB_RECORD_COPIED_KEY_EVIDENCE);
            let call = world.start_device(device, Start::default())?;
            // A device that kept the record that stops it is started, and begins no session.
            let stopped = state_of(world, device)?.role == cpb_role::CPB_ROLE_STOPPED;
            let started = call.is_ok() || (stopped && call.status == cpb_status::CPB_STATUS_STOPPED);
            settle_network(world, TEST)?;
            let ended = started && ends_where_the_step_leads(&mut ready, TEST, step, kept)?;
            let claim = Claim {
                test: TEST,
                requirements: &[],
                section: "api.md 5.2, 9.2",
                expected: "a write of the step confirmed with CPB_STATUS_STORAGE_FAILED gives a CPB_LOG_WARNING record \
                           with that status and the code of the platform and leaves cpb_core_last_error as it was; a \
                           group state certificate whose number was not stored is not taken; started again from the \
                           records it has, the device ends where the step leads",
                strength: Strength::Required,
            };
            let state = state_of(&mut ready.world, device)?;
            let observed = format!(
                "{step:?}, {kind:?}: asked to write it: {asked}; warning logged: {warned}; last error unchanged: \
                 {same_error}; not taken: {untaken}; start {:?}; role {:?}, ready {}, epoch {}, group state {}, \
                 stop reason {:?}",
                call.status, state.role, state.ready, state.epoch, state.group_state_number, state.stop_reason
            );
            let held = asked && warned && same_error && untaken && ended;
            if record(&ready.world, claim, &observed, held)? == Outcome::Failed {
                failed.push(observed);
            }
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The application reports that a write failed, and holds the new record all the same: after a restart it gives back
//! the record it holds, old or new, and the core goes on from either (api.md 5.2). Here the record says something that
//! the device has left behind since: that the group was closed in an epoch before its own, that the group owner removed
//! it with a group state before the one it holds, or what the host gave it in a bootstrapping that it gave up. The
//! device goes on as what it was.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::announcements::is_announcement;
use cpb_conformance::captured::{Captured, captured_host_with_members, owner_held_group_with_a_member};
use cpb_conformance::group::{CODE_VALID_SECONDS, Group, hosted_group, new_device, settle_network, state_of, step};
use cpb_conformance::group::{Member, step_ok};
use cpb_conformance::json::Value;
use cpb_conformance::manage::{Change, admission_changes, approve_on_captured_host, draft_changes};
use cpb_conformance::observe::required;
use cpb_conformance::runs::run_suite;
use cpb_conformance::{Failure, fail_if_any, record};
use cpb_simulator::world::{RecordFault, StoreFault};
use cpb_simulator::{Envelope, Participant, Start, World};
use cpb_sys::{cpb_record_kind, cpb_role, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x4B45_5054_5F4E_4557;
/// The address that the messages of the group owner come from.
const OWNER_ADDRESS: &[u8] = b"owner";
/// Group members besides the host.
const MEMBERS: usize = 2;
const SECTION: &str = "api.md 3.1, 5.2";

/// The next write of a record of `kind` by `device` is carried out and reported as failed.
fn write_is_kept_though_it_fails(world: &mut World, device: usize, kind: cpb_record_kind) {
    world.met_fault = None;
    world.planned_record_fault =
        Some(RecordFault { devices: vec![device], kind, is_deletion: false, fault: StoreFault::FailsYetIsCarriedOut });
}

/// What a device is: its role, its epoch and the number of the group state it holds.
type Standing = (cpb_role, u16, u32);

fn standing_of(world: &mut World, device: usize) -> Result<Standing, Failure> {
    let state = state_of(world, device)?;
    Ok((state.role, state.epoch, state.group_state_number))
}

/// The write met its fault, and the device is what it was `before`: the record is not in force.
fn is_not_in_force(
    world: &mut World,
    test: &str,
    device: usize,
    (kind, before): (cpb_record_kind, Standing),
) -> Result<(), Failure> {
    let now = standing_of(world, device)?;
    let observed = format!("the write of {kind:?} that failed: {:?}; {before:?} before, {now:?} now", world.met_fault);
    let expected = "a device whose write of such a record failed stays what it was";
    step(world, test, "api.md 5.2", expected, &observed, world.met_fault.is_some() && now == before)
}

/// The device loses its power and starts from every record that its application holds: what it was and what it is
/// then, and whether that is the same.
fn goes_on_after_a_restart(world: &mut World, test: &str, device: usize) -> Result<(String, bool), Failure> {
    let before = standing_of(world, device)?;
    world.lose_power(device)?;
    let call = world.start_device(device, Start::default())?;
    let after = standing_of(world, device)?;
    let goes_on = call.status == cpb_status::CPB_STATUS_OK && after == before;
    if goes_on {
        settle_network(world, test)?;
    }
    Ok((format!("{before:?}, then {} returned {:?} and {after:?}", call.function, call.status), goes_on))
}

/// A group member was given the group closure of its epoch, and then an owner key update from the same Group, which
/// takes it to the next one: the closure is of an epoch it has left (format 6.6).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_kept_closure_does_not_stop_a_member_of_a_later_epoch() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/records_kept_after_failures.rs::\
                        a_kept_closure_does_not_stop_a_member_of_a_later_epoch";
    const KIND: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_CLOSURE;
    let mut world = World::new(SEED);
    let captured = Captured::attach(&mut world)?;
    let (_, owner, member) = owner_held_group_with_a_member(&mut world, TEST, &captured, run_suite(TEST)?)?;
    settle_network(&mut world, TEST)?;
    let device = member.device;
    let closure = captured.owner_message(&owner, "owner_closure", [])?;
    let update = captured.owner_message(&owner, "owner_key_update", [])?;
    let before = standing_of(&mut world, device)?;
    write_is_kept_though_it_fails(&mut world, device, KIND);
    let call = world.inject(Participant::Device(device), OWNER_ADDRESS, closure)?;
    step_ok(&world, TEST, "format 6.6", call)?;
    is_not_in_force(&mut world, TEST, device, (KIND, before))?;
    let call = world.inject(Participant::Device(device), OWNER_ADDRESS, update)?;
    step_ok(&world, TEST, "format 6.5", call)?;
    settle_network(&mut world, TEST)?;
    let moved = standing_of(&mut world, device)?;
    step(
        &world,
        TEST,
        "format 6.5",
        "the member takes the owner key update and is in the next epoch",
        &format!("{before:?} then {moved:?}"),
        moved.0 == cpb_role::CPB_ROLE_MEMBER && moved.1 > before.1,
    )?;
    let (observed, held) = goes_on_after_a_restart(&mut world, TEST, device)?;
    let claim = required(
        TEST,
        &[],
        "api.md 3.1, 5.2; format 6.6",
        "a group member took an owner key update after the write of a group closure failed; started again from its \
         records, of which one is that closure, it is a group member of its epoch",
    );
    record(&world, claim, &observed, held)?;
    fail_if_any(TEST, SEED, &(!held).then_some(observed).into_iter().collect::<Vec<_>>())
}

/// What a device takes after the group state without it.
#[derive(Clone, Copy, Debug)]
enum Later {
    /// A group state that names it again.
    GroupState,
    /// An owner key update.
    OwnerKeyUpdate,
}

/// The messages with which `member` announced its session since `mark`.
fn announced_since(world: &World, member: &Member, mark: usize) -> Vec<Envelope> {
    let sent = world.sent_since(Participant::Device(member.device), mark).into_iter();
    sent.filter(|envelope| is_announcement(envelope)).cloned().collect()
}

/// The host is given the announcements of a member, and answers.
fn host_hears(world: &mut World, test: &str, group: &Group, announced: &[Envelope]) -> Result<(), Failure> {
    for envelope in announced {
        world.inject(Participant::Captured(group.host.device), &envelope.from_address, envelope.bytes.clone())?;
    }
    settle_network(world, test)
}

/// A group member was shown that a group state does not name it, and then takes what is later than that removal.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_kept_removal_does_not_stop_a_member_that_took_something_later() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/records_kept_after_failures.rs::\
                        a_kept_removal_does_not_stop_a_member_that_took_something_later";
    const KIND: cpb_record_kind = cpb_record_kind::CPB_RECORD_REMOVED;
    let suite = run_suite(TEST)?;
    let claim = required(
        TEST,
        &[],
        "api.md 3.1, 5.2, 7.4; format 7.6, 11.3",
        "a group member took a group state that names it, or an owner key update, after the write of its removal by \
         an earlier group state failed; started again from its records, of which one is that removal, it is a group \
         member with what it took",
    );
    let mut failed = Vec::new();
    for later in [Later::GroupState, Later::OwnerKeyUpdate] {
        let mut world = World::new(SEED);
        let captured = Captured::attach(&mut world)?;
        let (group, host) = captured_host_with_members(&mut world, TEST, &captured, suite, MEMBERS)?;
        captured.set(&mut world, &host, "answer_unknown_keys", Value::Bool(true))?;
        let member = group.members.first().cloned().ok_or("the group has no member")?;
        let participant = Participant::Device(member.device);
        world.isolated.push(participant);
        approve_on_captured_host_settled(&mut world, TEST, &group, &member, false)?;
        world.isolated.clear();
        let mark = world.mark();
        let before = standing_of(&mut world, member.device)?;
        write_is_kept_though_it_fails(&mut world, member.device, KIND);
        let call = world.start_session(member.device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        let announced = announced_since(&world, &member, mark);
        settle_network(&mut world, TEST)?;
        is_not_in_force(&mut world, TEST, member.device, (KIND, before))?;
        match later {
            Later::GroupState => {
                approve_on_captured_host_settled(&mut world, TEST, &group, &member, true)?;
                host_hears(&mut world, TEST, &group, &announced)?;
            }
            Later::OwnerKeyUpdate => {
                let store = group.store.as_ref().ok_or("the group has no key store")?;
                let update = store.captured.owner_message(&store.keys, "owner_key_update", [])?;
                let call = world.inject(participant, OWNER_ADDRESS, update)?;
                step_ok(&world, TEST, "format 6.5", call)?;
                settle_network(&mut world, TEST)?;
            }
        }
        let now = standing_of(&mut world, member.device)?;
        step(
            &world,
            TEST,
            "format 6.5, 7.4, 11.3",
            "the member takes what is later than its removal",
            &format!("{later:?}: {before:?} then {now:?}"),
            now.0 == cpb_role::CPB_ROLE_MEMBER && (now.1, now.2) > (before.1, before.2),
        )?;
        let (observed, held) = goes_on_after_a_restart(&mut world, TEST, member.device)?;
        let observed = format!("{later:?}: {observed}");
        record(&world, claim, &observed, held)?;
        failed.extend((!held).then_some(observed));
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner approves on the captured host a group state that names `member` again, or none of it.
fn approve_on_captured_host_settled(
    world: &mut World,
    test: &str,
    group: &Group,
    member: &Member,
    is_named: bool,
) -> Result<(), Failure> {
    let changes = if is_named {
        admission_changes(&[(member.key.clone(), member.name.clone())])
    } else {
        draft_changes(&[Change::Remove(&member.reference)])
    };
    approve_on_captured_host(world, group, changes)?;
    settle_network(world, test)
}

/// A new device gives up a bootstrapping amid the records of what the host gave it, one of which it was told is not
/// written. Nothing of that is left in the way of its next start: it is the new device it was, and may be
/// bootstrapped.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn what_is_kept_of_a_bootstrapping_given_up_does_not_keep_a_device_from_starting() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/records_kept_after_failures.rs::\
                        what_is_kept_of_a_bootstrapping_given_up_does_not_keep_a_device_from_starting";
    const KINDS: [cpb_record_kind; 4] = [
        cpb_record_kind::CPB_RECORD_SHOWN_GROUP_STATE,
        cpb_record_kind::CPB_RECORD_HOST_LINE,
        cpb_record_kind::CPB_RECORD_GROUP_STATE,
        cpb_record_kind::CPB_RECORD_GROUP,
    ];
    let suite = run_suite(TEST)?;
    let claim = required(
        TEST,
        &[],
        SECTION,
        "a new device begins a session after the write of a record of its bootstrapping failed, and starts again from \
         the records that its application holds, that one among them: every call of the startup returns CPB_STATUS_OK",
    );
    let mut failed = Vec::new();
    for kind in KINDS {
        let mut world = World::new(SEED);
        let group = hosted_group(&mut world, TEST, suite)?;
        let device = new_device(&mut world, TEST, "new device", suite)?;
        let (issued, code) = world.issue_bootstrapping_code(group.host.device, CODE_VALID_SECONDS, None)?;
        step_ok(&world, TEST, "api.md 7.2", issued)?;
        write_is_kept_though_it_fails(&mut world, device, kind);
        let call = world.start_bootstrapping(device, &code.code, b"new device")?;
        step_ok(&world, TEST, "api.md 7.2", call)?;
        settle_network(&mut world, TEST)?;
        let met = world.met_fault;
        step(
            &world,
            TEST,
            "api.md 5.2, A.3",
            "a new device asks to store the record while it is bootstrapped",
            &format!("{kind:?}: the write that failed {met:?}"),
            met.is_some(),
        )?;
        world.isolated.push(Participant::Device(device));
        let call = world.start_session(device)?;
        step_ok(&world, TEST, "api.md 3.1", call)?;
        settle_network(&mut world, TEST)?;
        world.lose_power(device)?;
        let held: Vec<cpb_record_kind> = world.devices.get(device).map_or_else(Vec::new, |holder| {
            holder.store.names().into_iter().map(|name| cpb_record_kind(name.kind)).collect()
        });
        let call = world.start_device(device, Start::default())?;
        let observed = format!("{kind:?}: started from {held:?}, {} returned {:?}", call.function, call.status);
        let is_well = call.status == cpb_status::CPB_STATUS_OK;
        record(&world, claim, &observed, is_well)?;
        failed.extend((!is_well).then_some(observed));
    }
    fail_if_any(TEST, SEED, &failed)
}

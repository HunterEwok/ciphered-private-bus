// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What a device does with a group copy it took (format 11.5, 11.6; api.md 8.5): it keeps its role until
//! the owner key is updated on it, sends nothing until it is the host, brings the group to its group
//! state, and drops the copy when an owner key update made elsewhere moves it.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{rename_group, restart, update_owner_key};
use cpb_conformance::group::{Group, Member, epochs_changed_to, event_kinds, settle_network, state_of, step, step_ok};
use cpb_conformance::manage::{
    FormerHost, GROUP_COPY_PART, approve_on_new_host, give_group_copy, last_group_copy, next_owner_keys, owner_moved,
    update_owner_key_on,
};
use cpb_conformance::observe::{asked_to_write, holds_record, reported_kind, required, sent_kinds};
use cpb_conformance::states::{DeviceState, Subject, discards, expect_state, message_kind, reach};
use cpb_conformance::{Failure, fail_if_any, life_cycle_suite, record};
use cpb_simulator::results::Outcome;
use cpb_simulator::storage::{AfterPowerLoss, RecordName};
use cpb_simulator::{Participant, Start, World};
use cpb_sys::{
    CPB_FIRST_GROUP_STATE_NUMBER, cpb_core_state, cpb_event_kind, cpb_message_kind, cpb_record_kind, cpb_role,
    cpb_status,
};

/// The seed of every run in this file.
const SEED: u64 = 0x4e45_5748_4f53_5453;
/// The display name of a device the group did not name before.
const NEW_HOST_NAME: &[u8] = b"new host";
/// The display name of the group in a group state approved after the copy was taken.
const NEW_GROUP_NAME: &[u8] = b"renamed group";
/// A transport address no device of the world has.
const FOREIGN_ADDRESS: &[u8] = b"foreign address";
/// An epoch no test reaches: its owner key stands in an owner key update as the key after the revealed one,
/// so that the update differs from the one the group owner makes on another device.
const FAR_EPOCH: u16 = 9;
/// The epoch after the one the group is made in.
const NEXT_EPOCH: u16 = 1;
/// More writes than any device asks for in one owner key update: a run that gets here does not end.
const MOST_WRITES: usize = 64;

const APPROVED_CHANGE: cpb_record_kind = cpb_record_kind::CPB_RECORD_APPROVED_CHANGE;
const GROUP_COPY: cpb_record_kind = cpb_record_kind::CPB_RECORD_GROUP_COPY;
const HOSTED_GROUP: cpb_record_kind = cpb_record_kind::CPB_RECORD_HOSTED_GROUP;
const NEXT_OWNER_KEY_PROOF: cpb_record_kind = cpb_record_kind::CPB_RECORD_NEXT_OWNER_KEY_PROOF;
const OWNER_KEY_UPDATE: cpb_message_kind = cpb_message_kind::CPB_MESSAGE_OWNER_KEY_UPDATE;

/// The states in which a device takes a group copy (format C.3).
const TAKERS: [DeviceState; 4] =
    [DeviceState::NewDevice, DeviceState::Bootstrapped, DeviceState::MemberWithoutCertificate, DeviceState::Member];

/// The device of `subject` as a line of a group state names it.
fn as_member(world: &mut World, subject: &Subject) -> Result<Member, Failure> {
    let device = subject.device;
    if let Some(member) = subject.group.members.iter().find(|member| member.device == device) {
        return Ok(member.clone());
    }
    let (key, reference) = (world.device_key(device)?, world.key_reference_of(device)?);
    Ok(Member { device, key, reference, line: 0, name: NEW_HOST_NAME.to_vec() })
}

/// A device in `state` and the group copy the host saved last; with `linked`, the device has missed an
/// owner key update, which the copy holds.
fn taker_and_copy(
    world: &mut World,
    test: &str,
    state: DeviceState,
    linked: bool,
) -> Result<(Subject, Vec<u8>), Failure> {
    let subject = reach(world, test, state, life_cycle_suite())?;
    if linked {
        world.isolated.push(Participant::Device(subject.device));
        update_owner_key(world, test, &subject.group)?;
        world.isolated.clear();
    }
    let copy = last_group_copy(world, &subject.group)?;
    Ok((subject, copy))
}

/// Whether the device refuses to begin a draft as api.md 8.5 says until the owner key is updated.
fn begins_no_draft(world: &mut World, device: usize) -> Result<bool, Failure> {
    let call = world.draft_begin(device)?;
    Ok(call.status == cpb_status::CPB_STATUS_WRONG_STATE)
}

/// Gives the device of `subject` the copy: it takes it without a new role, but for a new device, which is
/// a host without a group state; without an owner key update in the copy a device with a session keeps it
/// and sends nothing.
fn takes_the_copy(
    world: &mut World,
    test: &str,
    subject: &Subject,
    (copy, linked): (&[u8], bool),
) -> Result<Option<String>, Failure> {
    let device = subject.device;
    let participant = Participant::Device(device);
    let before: cpb_core_state = state_of(world, device)?;
    let mark = world.mark();
    give_group_copy(world, test, &subject.group, device, copy)?;
    let quiet = world.sent_since(participant, mark).is_empty();
    let after = state_of(world, device)?;
    let role =
        if subject.state == DeviceState::NewDevice { cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE } else { before.role };
    let same_session = after.boot_count == before.boot_count
        && after.ready == before.ready
        && !reported_kind(world, device, mark, cpb_event_kind::CPB_EVENT_SESSION_STARTED);
    let epoch = if linked { NEXT_EPOCH } else { 0 };
    let kept = holds_record(world, device, NEXT_OWNER_KEY_PROOF);
    let hosts = holds_record(world, device, HOSTED_GROUP);
    let no_draft = begins_no_draft(world, device)?;
    let expected = "a device takes a group copy: a new device is a host without a group state, any other keeps its \
                    role; it is in the latest epoch of the copy; without an owner key update in the copy it sends \
                    nothing and keeps its session and its certificate; it keeps CPB_RECORD_NEXT_OWNER_KEY_PROOF, \
                    writes no CPB_RECORD_HOSTED_GROUP, and cpb_core_draft_begin returns CPB_STATUS_WRONG_STATE";
    let observed = format!(
        "{}, owner key update in the copy {linked}: role {:?}, epoch {}, session kept {same_session}, nothing sent \
         {quiet}; proof kept {kept}, hosted Group written {hosts}; no draft {no_draft}; events: {}",
        subject.state.name(),
        after.role,
        after.epoch,
        event_kinds(world, participant, mark)
    );
    let calm = linked || (quiet && (same_session || subject.state == DeviceState::NewDevice));
    let held = after.role == role && after.epoch == epoch && calm && kept && !hosts && no_draft;
    let claim = required(test, &["T-119", "T-122"], "format 11.5, C.3; api.md 8.5, A.3", expected);
    Ok((record(world, claim, &observed, held)? == Outcome::Failed).then_some(observed))
}

/// The group owner updates the owner key on the device that took the copy: it ends its session, sends
/// nothing and is a host without a group state.
fn takes_the_update(world: &mut World, test: &str, subject: &Subject) -> Result<Option<String>, Failure> {
    let device = subject.device;
    let participant = Participant::Device(device);
    let before = state_of(world, device)?;
    let mark = world.mark();
    update_owner_key_on(world, test, &subject.group, device)?;
    settle_network(world, test)?;
    let after = state_of(world, device)?;
    let sent = sent_kinds(world, device, mark);
    let epochs = epochs_changed_to(world, participant, mark);
    let no_session = world.start_session(device)?.status == cpb_status::CPB_STATUS_WRONG_STATE;
    let expected = "once the owner key is updated on a device that took a group copy, it is a host without a group \
                    state in the next epoch, reports CPB_EVENT_EPOCH_CHANGED once and sends nothing; it begins no \
                    session: cpb_core_start_session returns CPB_STATUS_WRONG_STATE";
    let observed = format!(
        "{}: role {:?}, epoch {} then {}, reported {epochs:?}; sent {sent:?}; begins no session {no_session}",
        subject.state.name(),
        after.role,
        before.epoch,
        after.epoch
    );
    let next = before.epoch.saturating_add(1);
    let held = after.role == cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE
        && after.epoch == next
        && epochs == [next]
        && sent.is_empty()
        && no_session;
    let claim = required(test, &["T-119", "T-122"], "format 11.4, 11.6; api.md 8.4, 8.5", expected);
    Ok((record(world, claim, &observed, held)? == Outcome::Failed).then_some(observed))
}

/// Every group member of `group`, the former host with them, is ready in the first group state of the
/// host's epoch, and the host is ready.
fn all_follow(world: &mut World, group: &Group) -> Result<(bool, String), Failure> {
    let host = state_of(world, group.host.device)?;
    let mut all =
        host.role == cpb_role::CPB_ROLE_HOST && host.ready && host.group_state_number == CPB_FIRST_GROUP_STATE_NUMBER;
    let mut shown = Vec::new();
    for member in &group.members {
        let state = state_of(world, member.device)?;
        all &= state.role == cpb_role::CPB_ROLE_MEMBER
            && state.ready
            && (state.epoch, state.group_state_number) == (host.epoch, host.group_state_number);
        shown.push((state.role, state.ready, state.epoch, state.group_state_number));
    }
    let observed = format!(
        "host: role {:?}, ready {}, epoch {}, group state {}; group members {shown:?}",
        host.role, host.ready, host.epoch, host.group_state_number
    );
    Ok((all, observed))
}

/// A new device, a bootstrapped device and a group member, with a group state certificate or without,
/// become the host with a group copy, with an owner key update in it or none: each takes the copy and
/// keeps its role, a new device but for it being a host without a group state; the owner key update makes
/// it a host without a group state that sends nothing; the group state approved on it makes it the
/// host, and every group member and the former host follow it. The power fails after each step but the
/// last: the device goes on from its records.
///
/// Requirement: T-119
/// Requirement: T-122
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_device_that_takes_a_group_copy_becomes_the_host() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/new_hosts.rs::a_device_that_takes_a_group_copy_becomes_the_host";
    let mut failed = Vec::new();
    for (state, linked) in TAKERS.into_iter().flat_map(|state| [false, true].map(|linked| (state, linked))) {
        let mut world = World::new(SEED);
        let (mut subject, copy) = taker_and_copy(&mut world, TEST, state, linked)?;
        failed.extend(takes_the_copy(&mut world, TEST, &subject, (&copy, linked))?);
        settle_network(&mut world, TEST)?;
        restart(&mut world, TEST, subject.device)?;
        let no_draft = begins_no_draft(&mut world, subject.device)?;
        step(
            &world,
            TEST,
            "format 11.5, 11.6; api.md 8.5",
            "after a restart the device still holds the group copy and begins no draft before the owner key is updated",
            state.name(),
            no_draft,
        )?;
        failed.extend(takes_the_update(&mut world, TEST, &subject)?);
        restart(&mut world, TEST, subject.device)?;
        let new_host = as_member(&mut world, &subject)?;
        approve_on_new_host(&mut world, TEST, &mut subject.group, &new_host, FormerHost::Stays)?;
        settle_network(&mut world, TEST)?;
        let (held, seen) = all_follow(&mut world, &subject.group)?;
        let expected = "the group state approved on the device makes it the host, ready, with the first group state \
                        of its epoch; every other group member and the former host are ready in that group state";
        let observed = format!("{}, owner key update in the copy {linked}: {seen}", state.name());
        let claim = required(TEST, &["T-119", "T-122"], "format 7.4, 11.3, 11.6, C.3; api.md 8.5", expected);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// What the power leaves of the writes a device asked for and did not see confirmed (api.md 5.2).
#[derive(Clone, Copy, Debug)]
enum LeftOver {
    Nothing,
    Everything,
    /// The write in this place among them, the oldest first, and no other.
    Only(usize),
}

impl LeftOver {
    /// What becomes of the write in `place`.
    fn of(self, place: usize) -> AfterPowerLoss {
        let is_written = match self {
            Self::Nothing => false,
            Self::Everything => true,
            Self::Only(only) => only == place,
        };
        if is_written { AfterPowerLoss::New } else { AfterPowerLoss::Old }
    }
}

/// Where the power of a device fails in an owner key update made on it.
#[derive(Clone, Copy, Debug)]
struct Cut {
    /// How many of the writes it asks for are confirmed before, one after another.
    confirmed: usize,
    /// What becomes of those it had asked for and not seen confirmed.
    left: LeftOver,
}

/// The names of the writes a device waits for, the oldest first.
fn waited_for(world: &World, device: usize) -> Vec<RecordName> {
    let pending = world.devices.get(device).map(|holder| holder.store.pending()).unwrap_or_default();
    pending.iter().map(|pending| pending.name).collect()
}

/// Confirms `count` writes of the device one after another, the oldest first, or all if it asks for
/// fewer; the others wait. Gives their names.
fn confirm_the_oldest(world: &mut World, device: usize, count: usize) -> Result<Vec<RecordName>, Failure> {
    let mut confirmed = Vec::new();
    while confirmed.len() < count {
        let pending = world.devices.get(device).and_then(|holder| holder.store.pending().first());
        let Some((name, store_id)) = pending.map(|pending| (pending.name, pending.store_id)) else { break };
        world.answer_picked_stores(device, |pending| pending.store_id == store_id)?;
        confirmed.push(name);
    }
    Ok(confirmed)
}

/// Starts a device again from its records and gives what each call returned: a group copy it asks for is
/// saved only once it was told the time (api.md 3.1, 8.3). After a call that failed no other is made.
fn starts_again(world: &mut World, test: &str, device: usize) -> Result<Vec<cpb_status>, Failure> {
    let ok = cpb_status::CPB_STATUS_OK;
    let now = world.now;
    world.left_unconfirmed.push((device, GROUP_COPY));
    let mut statuses = vec![world.prepare_device(device, Start::default())?.status];
    if statuses == [ok] {
        statuses.push(world.tell_time(device, now)?.status);
    }
    let without_session = cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE;
    if statuses == [ok, ok] && state_of(world, device)?.role != without_session {
        statuses.push(world.start_session(device)?.status);
    }
    world.left_unconfirmed.clear();
    if statuses.iter().all(|status| *status == ok) {
        world.answer_held_stores(device)?;
        settle_network(world, test)?;
        statuses.push(world.tell_time(device, now)?.status);
        settle_network(world, test)?;
    }
    Ok(statuses)
}

/// One run of `an_update_on_a_new_host_outlasts_a_loss_of_power`: a device in `state` took a group copy, and
/// its power fails at `cut` of the owner key update made on it. Puts into `waited` how many writes the device
/// waited for at that moment, and gives what was seen if it was not as the text says.
fn power_fails_in_the_update(
    test: &str,
    state: DeviceState,
    cut: Cut,
    waited: &mut usize,
) -> Result<Option<String>, Failure> {
    let mut world = World::new(SEED);
    let (mut subject, copy) = taker_and_copy(&mut world, test, state, false)?;
    let device = subject.device;
    give_group_copy(&mut world, test, &subject.group, device, &copy)?;
    settle_network(&mut world, test)?;
    let before = state_of(&mut world, device)?;
    let (next, after_next) = next_owner_keys(&mut world, &subject.group)?;
    world.store_policy.hold = true;
    let call = world.update_owner_key(device, &next, &after_next)?;
    step_ok(&world, test, "api.md 8.4, 8.5", call)?;
    let mut written = confirm_the_oldest(&mut world, device, cut.confirmed)?;
    let waiting = waited_for(&world, device);
    *waited = waiting.len();
    let mut places = 0..waiting.len();
    world.lose_power_choosing(device, |_| places.next().map_or(AfterPowerLoss::Old, |place| cut.left.of(place)))?;
    world.store_policy.hold = false;
    let left = waiting.iter().enumerate().filter(|(place, _)| cut.left.of(*place) == AfterPowerLoss::New);
    written.extend(left.map(|(_, name)| *name));
    let approved = written.iter().any(|name| name.kind == APPROVED_CHANGE.0);

    let statuses = starts_again(&mut world, test, device)?;
    let kinds: Vec<cpb_record_kind> = written.iter().map(|name| cpb_record_kind(name.kind)).collect();
    let mut observed = format!(
        "{}, power lost after {} writes were confirmed, {:?} left of {} more; written {kinds:?}; the calls of the \
         start {statuses:?}",
        state.name(),
        cut.confirmed,
        cut.left,
        waiting.len()
    );
    let started = statuses.iter().all(|status| *status == cpb_status::CPB_STATUS_OK);
    let asked = approved || !waiting.is_empty();
    let mut held = started && asked;
    if started {
        let after = state_of(&mut world, device)?;
        observed = format!("{observed}; role {:?}, epoch {} then {}", after.role, before.epoch, after.epoch);
        held &= if approved { is_moved(&after, &before) } else { is_as_before(&world, device, &after, &before) };
    }
    let expected = "a device that took a group copy and loses its power at any write of the owner key update made on \
                    it starts again: cpb_core_load_record of every record, cpb_core_handle_timeout and, but for a host \
                    without a group state, cpb_core_start_session return CPB_STATUS_OK. Without \
                    CPB_RECORD_APPROVED_CHANGE written it is as it was before the update and holds the copy; with it \
                    written it gives its group copy again and is then a host without a group state in the next epoch";
    let requirements = ["T-077", "T-078", "T-079", "T-127", "T-132"];
    let claim = required(test, &requirements, "format 11.3, 11.4, 11.6, C.3; api.md 5.2, 8.4, 8.5", expected);
    if record(&world, claim, &observed, held)? == Outcome::Failed {
        return Ok(Some(observed));
    }

    if !approved {
        let call = world.update_owner_key(device, &next, &after_next)?;
        step_ok(&world, test, "api.md 8.4, format 11.4", call)?;
        settle_network(&mut world, test)?;
    }
    owner_moved(&mut world, &subject.group, &after_next)?;
    let new_host = as_member(&mut world, &subject)?;
    approve_on_new_host(&mut world, test, &mut subject.group, &new_host, FormerHost::Stays)?;
    settle_network(&mut world, test)?;
    let (follow, seen) = all_follow(&mut world, &subject.group)?;
    let expected = "after a loss of power in the owner key update, made again if nothing was left of it, the group \
                    state approved on the device makes it the host, and every other device of the group follows it";
    let claim = required(test, &requirements, "format 11.3, 11.4, 11.6; api.md 8.4, 8.5", expected);
    let observed = format!("{}, {cut:?}: {seen}", state.name());
    let failed = record(&world, claim, &observed, follow)? == Outcome::Failed;
    Ok(failed.then_some(observed))
}

/// One run of the test: how many writes the device waited for when its power failed, and what was seen if it was
/// not as the text says. A run that ended early, on a property of the bus that did not hold among others, names
/// its device and its loss of power too, and the runs after it are still made.
fn run_with(test: &str, state: DeviceState, cut: Cut) -> (usize, Option<String>) {
    let mut waited = 0;
    let seen = power_fails_in_the_update(test, state, cut, &mut waited).unwrap_or_else(|error| {
        Some(format!(
            "{}, power lost after {} writes were confirmed, {:?} left of {waited} more; the run ended early: {error:?}",
            state.name(),
            cut.confirmed,
            cut.left
        ))
    });
    (waited, seen)
}

/// Whether the device is the host without a group state of the epoch after the one of `before`.
fn is_moved(after: &cpb_core_state, before: &cpb_core_state) -> bool {
    after.role == cpb_role::CPB_ROLE_HOST_WITHOUT_GROUP_STATE && after.epoch == before.epoch.saturating_add(1)
}

/// Whether the device shows the role, the epoch and the group state of `before` and holds the group copy it
/// took, with nothing approved.
fn is_as_before(world: &World, device: usize, after: &cpb_core_state, before: &cpb_core_state) -> bool {
    (after.role, after.epoch, after.group_state_number) == (before.role, before.epoch, before.group_state_number)
        && holds_record(world, device, NEXT_OWNER_KEY_PROOF)
        && !holds_record(world, device, APPROVED_CHANGE)
}

/// A new device, a bootstrapped device and a group member, with a group state certificate or without, take a
/// group copy, all of whose records are written, and the group owner updates the owner key on them. The power
/// fails before the first write of that step and after each one, with those the device asked for and did not
/// see confirmed all lost, all written, or one of them written. The device starts again and stands before the
/// step or after it, never between (format 11.3, 11.4; api.md 5.2), and becomes the host.
///
/// Requirement: T-077
/// Requirement: T-078
/// Requirement: T-079
/// Requirement: T-127
/// Requirement: T-132
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_update_on_a_new_host_outlasts_a_loss_of_power() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/new_hosts.rs::an_update_on_a_new_host_outlasts_a_loss_of_power";
    let mut failed = Vec::new();
    for state in TAKERS {
        let mut ended = false;
        for confirmed in 0..MOST_WRITES {
            let (waiting, seen) = run_with(TEST, state, Cut { confirmed, left: LeftOver::Nothing });
            failed.extend(seen);
            if waiting == 0 {
                ended = true;
                break;
            }
            // The oldest write alone is what the next round leaves, and so is the only one.
            let others = (1..waiting).map(LeftOver::Only);
            let all = (waiting > 1).then_some(LeftOver::Everything);
            for left in all.into_iter().chain(others) {
                failed.extend(run_with(TEST, state, Cut { confirmed, left }).1);
            }
        }
        if !ended {
            failed.push(format!("{}: the update asked for {MOST_WRITES} writes and more", state.name()));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// A device in `state` took the group copy, and with `approved` the group owner updates the owner key on it,
/// whose group copy is not saved yet. It then takes no other copy.
fn holds_a_copy(world: &mut World, test: &str, state: DeviceState, approved: bool) -> Result<Subject, Failure> {
    let (subject, copy) = taker_and_copy(world, test, state, false)?;
    let device = subject.device;
    give_group_copy(world, test, &subject.group, device, &copy)?;
    if approved {
        let (next, after_next) = next_owner_keys(world, &subject.group)?;
        world.left_unconfirmed.push((device, GROUP_COPY));
        let call = world.update_owner_key(device, &next, &after_next)?;
        step_ok(world, test, "api.md 8.4, 8.5", call)?;
        let waits = asked_to_write(world, device, GROUP_COPY).is_some();
        let again = world.take_group_copy(device, &copy, GROUP_COPY_PART, &next)?;
        step(
            world,
            test,
            "format 11.4, 11.5; api.md 8.4, 8.5",
            "the device asks to store the group copy of the owner key update, and until that is saved \
             cpb_core_take_group_copy returns CPB_STATUS_WRONG_STATE",
            &format!("group copy asked for {waits}; another copy {:?}", again.status),
            waits && again.status == cpb_status::CPB_STATUS_WRONG_STATE,
        )?;
    }
    Ok(subject)
}

/// A device that took a group copy goes on as before while the group stays in its epoch: a later group
/// state of that epoch leaves the copy with it, and the owner key can be updated on it. An owner key
/// update made on the host moves it to the next epoch: it drops the copy and an owner key update
/// approved on it, another one, whose group copy is not saved; it keeps its role, the functions of the
/// group owner return `CPB_STATUS_NOT_HOST`, and after a restart it asks for no group copy (format 11.5).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn an_update_made_elsewhere_drops_the_group_copy() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/new_hosts.rs::an_update_made_elsewhere_drops_the_group_copy";
    let mut failed = Vec::new();
    for (state, approved) in [DeviceState::Bootstrapped, DeviceState::Member]
        .into_iter()
        .flat_map(|state| [false, true].map(|approved| (state, approved)))
    {
        let mut world = World::new(SEED);
        let subject = holds_a_copy(&mut world, TEST, state, approved)?;
        let (group, device) = (&subject.group, subject.device);
        let participant = Participant::Device(device);
        let before = state_of(&mut world, device)?;
        rename_group(&mut world, TEST, group, NEW_GROUP_NAME)?;
        let kept = holds_record(&world, device, NEXT_OWNER_KEY_PROOF);
        let (next, _) = next_owner_keys(&mut world, group)?;
        let other_after_next = world.owner_key(group.owner, FAR_EPOCH)?;
        let mark = world.mark();
        let call = world.update_owner_key(group.host.device, &next, &other_after_next)?;
        step_ok(&world, TEST, "api.md 8.4", call)?;
        settle_network(&mut world, TEST)?;
        let after = state_of(&mut world, device)?;
        let epochs = epochs_changed_to(&world, participant, mark);
        let dropped =
            ![NEXT_OWNER_KEY_PROOF, APPROVED_CHANGE].into_iter().any(|kind| holds_record(&world, device, kind));
        let statuses = [
            world.update_owner_key(device, &other_after_next, &next)?.status,
            world.sign_group_closure(device, &other_after_next)?.status,
            world.draft_begin(device)?.status,
        ];
        restart(&mut world, TEST, device)?;
        let now = world.now;
        let call = world.tell_time(device, now)?;
        step_ok(&world, TEST, "api.md 4.2", call)?;
        let asked_again = asked_to_write(&world, device, GROUP_COPY).is_some();
        let role = state_of(&mut world, device)?.role;
        let expected = "a later group state of its epoch leaves a device the group copy it took; an owner key update \
                        made on the host moves it to the next epoch in its role and drops the copy with what was \
                        approved on it: cpb_core_update_owner_key, cpb_core_sign_group_closure and \
                        cpb_core_draft_begin return CPB_STATUS_NOT_HOST, and after a restart it asks for no group copy";
        let observed = format!(
            "{}, update approved on it {approved}: copy kept through a group state of its epoch {kept}; then epoch {} \
             (reported {epochs:?}), role {:?}, copy dropped {dropped}; update, closure and draft {statuses:?}; after a \
             restart role {role:?}, group copy asked for {asked_again}",
            state.name(),
            after.epoch,
            after.role
        );
        let held = kept
            && after.epoch == NEXT_EPOCH
            && epochs.iter().all(|epoch| *epoch == NEXT_EPOCH)
            && (epochs.len() == 1 || state == DeviceState::Bootstrapped)
            && (after.role, role) == (before.role, before.role)
            && dropped
            && statuses.iter().all(|status| *status == cpb_status::CPB_STATUS_NOT_HOST)
            && !asked_again;
        let claim = required(TEST, &[], "format 11.4, 11.5, 11.6, C.3; api.md 8.5", expected);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner updates the owner key on a device that took a group copy; before the copy with that
/// update is saved, the same update comes from the network, since it was made on the host too. The device
/// discards it and takes the update in the order of its approval: it is a host without a group state and
/// not a group member of the next epoch (format 11.4, 11.6).
///
/// Requirement: R-075
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_update_approved_on_a_new_host_is_not_taken_from_the_network() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/new_hosts.rs::the_update_approved_on_a_new_host_is_not_taken_from_the_network";
    let mut failed = Vec::new();
    for state in [DeviceState::Bootstrapped, DeviceState::Member] {
        let mut world = World::new(SEED);
        let subject = holds_a_copy(&mut world, TEST, state, true)?;
        let (group, device) = (&subject.group, subject.device);
        let (next, after_next) = next_owner_keys(&mut world, group)?;
        let mark = world.mark();
        let call = world.update_owner_key(group.host.device, &next, &after_next)?;
        step_ok(&world, TEST, "api.md 8.4", call)?;
        let update = world
            .sent_since(Participant::Device(group.host.device), mark)
            .into_iter()
            .find(|envelope| message_kind(&envelope.bytes) == Some(OWNER_KEY_UPDATE))
            .map(|envelope| envelope.bytes.clone())
            .ok_or("the host sent no owner key update")?;
        // The device hears of the host's epoch from this one message.
        let _ = world.take_in_flight();
        owner_moved(&mut world, group, &after_next)?;
        let claim = required(
            TEST,
            &["R-075"],
            "format 11.4, C.3",
            "a device that took a group copy discards the owner key update approved on it and not yet taken when it \
             comes from the network, and changes nothing",
        );
        let discarded = discards(&mut world, claim, device, FOREIGN_ADDRESS, update)?;
        world.left_unconfirmed.clear();
        world.answer_held_stores(device)?;
        settle_network(&mut world, TEST)?;
        let taken = expect_state(&mut world, TEST, device, DeviceState::HostWithoutGroupState).is_ok();
        let epoch = state_of(&mut world, device)?.epoch;
        if !discarded || !taken || epoch != NEXT_EPOCH {
            failed.push(format!("{}: discarded {discarded}, then taken {taken}, epoch {epoch}", state.name()));
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

/// The group owner closes the group on a device that took a group copy, before the owner key is updated on
/// it or after: it gives the group closure to the application, sends nothing and keeps its role. The
/// closure made before the update ends the group for the host, which is in the same epoch (format 6.6,
/// 11.6).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_device_with_a_group_copy_makes_the_group_closure() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/new_hosts.rs::a_device_with_a_group_copy_makes_the_group_closure";
    let mut failed = Vec::new();
    for (state, updated) in TAKERS.into_iter().flat_map(|state| [false, true].map(|updated| (state, updated))) {
        let mut world = World::new(SEED);
        let subject = holds_a_copy(&mut world, TEST, state, false)?;
        let (group, device) = (&subject.group, subject.device);
        if updated {
            update_owner_key_on(&mut world, TEST, group, device)?;
        }
        settle_network(&mut world, TEST)?;
        let role = state_of(&mut world, device)?.role;
        let (next, _) = next_owner_keys(&mut world, group)?;
        let (mark, given) = (world.mark(), world.given_to_application.len());
        let call = world.sign_group_closure(device, &next)?;
        let sent = world.sent_since(Participant::Device(device), mark).len();
        let same_role = state_of(&mut world, device)?.role == role;
        let closures: Vec<Vec<u8>> =
            world.given_to_application.iter().skip(given).map(|(_, closure)| closure.clone()).collect();
        let mut host_role = None;
        if let (false, Some(closure)) = (updated, closures.first()) {
            let _ = world.inject(Participant::Device(group.host.device), FOREIGN_ADDRESS, closure.clone())?;
            settle_network(&mut world, TEST)?;
            host_role = Some(state_of(&mut world, group.host.device)?.role);
        }
        let expected = "a device that took a group copy makes the group closure of its epoch, before the owner key is \
                        updated on it or after: one message for the application, nothing sent, the same role; the host \
                        takes the closure of its epoch: CPB_ROLE_HOST_AFTER_CLOSURE";
        let observed = format!(
            "{}, owner key updated {updated}: {:?}, closures given {}, sent {sent}, same role {same_role}; host then \
             {host_role:?}",
            state.name(),
            call.status,
            closures.len()
        );
        let closed = updated || host_role == Some(cpb_role::CPB_ROLE_HOST_AFTER_CLOSURE);
        let held = call.is_ok() && closures.len() == 1 && sent == 0 && same_role && closed;
        let claim = required(TEST, &[], "format 6.6, 11.6; api.md 8.4", expected);
        if record(&world, claim, &observed, held)? == Outcome::Failed {
            failed.push(observed);
        }
    }
    fail_if_any(TEST, SEED, &failed)
}

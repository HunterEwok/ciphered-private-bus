// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The start of a core (api.md 3.1 and 5.2, format 15).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{group_with_members, step_ok};
use cpb_conformance::states::{DeviceState, reach};
use cpb_conformance::{Claim, Failure, Strength, check, life_cycle_suite};
use cpb_simulator::device::UnfitMemory;
use cpb_simulator::storage::Operation;
use cpb_simulator::{DeviceConfig, Participant, Start, World};
use cpb_sys::{cpb_core_state, cpb_event_kind, cpb_record_kind, cpb_role, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x5354_4152_5431;

/// The group members of the group whose member starts again.
const ONE_MEMBER: usize = 1;

fn holds_boot_count_write(world: &World, position: usize) -> bool {
    world.devices.get(position).is_some_and(|device| {
        device.store.pending().iter().any(|pending| {
            pending.name.kind == cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0
                && matches!(pending.operation, Operation::Write(_))
        })
    })
}

fn session_started_since(world: &World, participant: Participant, mark: usize) -> bool {
    world.events_since(participant, mark).iter().any(|event| event.kind == cpb_event_kind::CPB_EVENT_SESSION_STARTED)
}

/// A group member that starts again: until the application confirms the record of the boot count
/// and the random seed, the core sends nothing and announces no session; once it confirms it, the
/// core announces the session.
///
/// Requirement: F-036
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn session_is_announced_only_after_boot_count_is_stored() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/start.rs::session_is_announced_only_after_boot_count_is_stored";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, life_cycle_suite(), ONE_MEMBER)?;
    let device = group.members.first().ok_or("the group has no member")?.device;
    let participant = Participant::Device(device);
    world.lose_power(device)?;
    let prepared = world.prepare_device(device, Start::default())?;
    step_ok(&world, TEST, "api.md 3.1", prepared)?;

    world.store_policy.hold = true;
    let mark = world.mark();
    let started = world.start_session(device)?;
    let held = holds_boot_count_write(&world, device);
    let quiet = world.sent_since(participant, mark).is_empty() && !session_started_since(&world, participant, mark);
    let before = Claim {
        test: TEST,
        requirements: &["F-036"],
        section: "api.md 3.1, 5.2; format 15",
        expected: "cpb_core_start_session of a group member returns CPB_STATUS_OK and asks to write \
                   CPB_RECORD_BOOT_COUNT_AND_SEED; nothing is sent and CPB_EVENT_SESSION_STARTED does not come \
                   before the write is confirmed",
        strength: Strength::Required,
    };
    let observed = format!(
        "start returned {:?}; boot count write asked: {held}; messages sent: {}; session started: {}",
        started.status,
        world.sent_since(participant, mark).len(),
        session_started_since(&world, participant, mark)
    );
    check(&world, before, &observed, started.is_ok() && held && quiet)?;

    world.answer_held_stores(device)?;
    world.store_policy.hold = false;
    let after = Claim {
        test: TEST,
        requirements: &["F-036"],
        section: "api.md 3.1; format 7.1",
        expected: "once the write is confirmed, the group member sends its announcement and \
                   CPB_EVENT_SESSION_STARTED comes",
        strength: Strength::Required,
    };
    let sent = world.sent_since(participant, mark).len();
    let announced = session_started_since(&world, participant, mark);
    let observed = format!("messages sent: {sent}; session started: {announced}");
    check(&world, after, &observed, sent > 0 && announced)
}

/// A new device, which holds no group, raises its boot count and begins a session at
/// `cpb_core_start_session`, but announces it only within bootstrapping (format C.3, row New
/// device, `cpb_core_start_session`): it asks to write the record of the boot count and the random
/// seed and, before and after the confirmation, sends nothing and reports no
/// `CPB_EVENT_SESSION_STARTED`.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn new_device_begins_a_session_without_announcing_it() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/start.rs::new_device_begins_a_session_without_announcing_it";
    let mut world = World::new(SEED);
    let device = world.add_device("new device", DeviceConfig::new(life_cycle_suite()));
    let participant = Participant::Device(device);
    let prepared =
        world.prepare_device(device, Start { generate_key: Some(life_cycle_suite()), ..Start::default() })?;
    step_ok(&world, TEST, "api.md 3.1", prepared)?;

    world.store_policy.hold = true;
    let mark = world.mark();
    let started = world.start_session(device)?;
    let held = holds_boot_count_write(&world, device);
    let sent_before = world.sent_since(participant, mark).len();
    let started_before = session_started_since(&world, participant, mark);
    world.answer_held_stores(device)?;
    world.store_policy.hold = false;
    let written = world.writes_since(participant, mark);
    let sent_after = world.sent_since(participant, mark).len();
    let started_after = session_started_since(&world, participant, mark);
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "format 7.1, 8.2, C.3; api.md 3.1, 5.2, A.2",
        expected: "cpb_core_start_session of a new device returns CPB_STATUS_OK and asks to write \
                   CPB_RECORD_BOOT_COUNT_AND_SEED; before and after the write is confirmed the device sends \
                   nothing and CPB_EVENT_SESSION_STARTED does not come",
        strength: Strength::Required,
    };
    let observed = format!(
        "start returned {:?}; boot count write asked: {held}; writes answered {written:?}; messages sent before \
         {sent_before}, after {sent_after}; session started before {started_before}, after {started_after}",
        started.status
    );
    let held_to = started.is_ok()
        && held
        && written.iter().any(|made| *made)
        && sent_after == 0
        && !started_before
        && !started_after;
    check(&world, claim, &observed, held_to)
}

/// The power fails after a new device asked to write the boot count and before the application
/// confirmed it; the record is then the old one or the new one. The device starts again from the
/// records it holds: the start returns `CPB_STATUS_OK`, its write is made, and as a device without a
/// group it announces nothing (format C.3).
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn restart_after_power_loss_before_confirmation_starts_again() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/start.rs::restart_after_power_loss_before_confirmation_starts_again";
    let mut world = World::new(SEED);
    let device = world.add_device("device", DeviceConfig::new(life_cycle_suite()));
    let participant = Participant::Device(device);
    let prepared =
        world.prepare_device(device, Start { generate_key: Some(life_cycle_suite()), ..Start::default() })?;
    step_ok(&world, TEST, "api.md 3.1", prepared)?;
    world.store_policy.hold = true;
    world.start_session(device)?;
    world.lose_power(device)?;
    world.store_policy.hold = false;
    let mark = world.mark();
    let restarted = world.start_device(device, Start::default())?;
    let written = world.writes_since(participant, mark);
    let sent = world.sent_since(participant, mark).len();
    let announced = session_started_since(&world, participant, mark);
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 5.2; format C.3",
        expected: "after a restart before the confirmation, the core continues from the record it is given, \
                   old or new: the start returns CPB_STATUS_OK, the record of its boot count is written, and \
                   the new device sends nothing and reports no CPB_EVENT_SESSION_STARTED",
        strength: Strength::Required,
    };
    let observed = format!(
        "{} returned {:?}; writes answered {written:?}; messages sent: {sent}; session started: {announced}",
        restarted.function, restarted.status
    );
    check(&world, claim, &observed, restarted.is_ok() && written.iter().any(|made| *made) && sent == 0 && !announced)
}

/// After `cpb_core_wipe`, every later call on the core returns `CPB_STATUS_WRONG_STATE` (api.md
/// 3.4). The stub passes this test too.
#[test]
fn wiped_core_answers_wrong_state() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/start.rs::wiped_core_answers_wrong_state";
    let mut world = World::new(SEED);
    let device = world.add_device("device", DeviceConfig::new(life_cycle_suite()));
    let core = world.devices.get_mut(device).ok_or("the device was not added")?;
    let made = core.power_on()?;
    let (wiped, _) = world.wipe_device(device)?;
    let (again, _) = world.wipe_device(device)?;
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 3.4",
        expected: "cpb_core_init and cpb_core_wipe return CPB_STATUS_OK; a later cpb_core_wipe returns \
                   CPB_STATUS_WRONG_STATE",
        strength: Strength::Required,
    };
    let observed = format!("init {:?}, wipe {:?}, second wipe {:?}", made.status, wiped.status, again.status);
    let held = made.is_ok() && wiped.is_ok() && again.status == cpb_status::CPB_STATUS_WRONG_STATE;
    check(&world, claim, &observed, held)
}

/// A message of one byte given to a wiped core: any bytes do, since the core answers no call.
const ANY_MESSAGE: &[u8] = &[0];
/// The address that message comes from.
const ANY_ADDRESS: &[u8] = b"after the wipe";
/// The number of a store request the wiped core never gave.
const ANY_STORE_ID: u32 = 1;
/// That store request confirmed as written.
const WRITTEN: bool = true;
/// The code of the platform of a write that succeeded: none.
const NO_PLATFORM_CODE: i32 = 0;

/// Calls on a wiped core other than the wipe that came before them: a new session, the time, a
/// message, the state snapshot, a store confirmation and a second wipe, each with its status, none
/// of them followed by polling.
fn calls_after_the_wipe(world: &mut World, device: usize) -> Result<Vec<(&'static str, cpb_status)>, Failure> {
    let now = world.now;
    let core = world.devices.get_mut(device).ok_or("no such device")?;
    let size = u32::try_from(size_of::<cpb_core_state>()).unwrap_or(u32::MAX);
    let calls = [
        core.start_session(now)?,
        core.handle_timeout(now)?,
        core.receive(now, ANY_ADDRESS, ANY_MESSAGE, ANY_MESSAGE.len())?,
        core.get_state_sized(size)?,
        core.confirm_store(ANY_STORE_ID, WRITTEN, NO_PLATFORM_CODE)?,
    ];
    let (again, _) = world.wipe_device(device)?;
    Ok(calls.iter().chain([&again]).map(|call| (call.function, call.status)).collect())
}

/// After `cpb_core_wipe`, every later call on the core returns `CPB_STATUS_WRONG_STATE` (api.md
/// 3.4): not only a second wipe, but a new session, the time, a message, the state snapshot and a
/// store confirmation.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_wiped_core_answers_every_call_with_wrong_state() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/start.rs::a_wiped_core_answers_every_call_with_wrong_state";
    let mut world = World::new(SEED);
    let group = group_with_members(&mut world, TEST, life_cycle_suite(), ONE_MEMBER)?;
    let device = group.members.first().ok_or("the group has no member")?.device;
    let (wiped, _) = world.wipe_device(device)?;
    let later = calls_after_the_wipe(&mut world, device)?;
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 3.4",
        expected: "a group member gives CPB_STATUS_OK to cpb_core_wipe, and CPB_STATUS_WRONG_STATE to every later \
                   call: cpb_core_start_session, cpb_core_handle_timeout, cpb_core_receive, cpb_core_get_state, \
                   cpb_core_confirm_store and cpb_core_wipe",
        strength: Strength::Required,
    };
    let observed = format!("wipe {:?}; later calls {later:?}", wiped.status);
    let held = wiped.is_ok() && later.iter().all(|(_, status)| *status == cpb_status::CPB_STATUS_WRONG_STATE);
    check(&world, claim, &observed, held)
}

/// A device that takes no further step can still be wiped (api.md 3.3, 3.4, 4.3): `cpb_core_wipe`
/// returns `CPB_STATUS_OK`, and every later call returns `CPB_STATUS_WRONG_STATE`, as for any core:
/// a second wipe and the other calls of `calls_after_the_wipe`.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_stopped_device_is_wiped() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/start.rs::a_stopped_device_is_wiped";
    let mut world = World::new(SEED);
    let subject = reach(&mut world, TEST, DeviceState::Stopped, life_cycle_suite())?;
    let role = cpb_conformance::group::state_of(&mut world, subject.device)?.role;
    let (wiped, _) = world.wipe_device(subject.device)?;
    let later = calls_after_the_wipe(&mut world, subject.device)?;
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 3.3, 3.4, 4.3",
        expected: "a stopped device gives CPB_STATUS_OK to cpb_core_wipe, and CPB_STATUS_WRONG_STATE to every later \
                   call: cpb_core_start_session, cpb_core_handle_timeout, cpb_core_receive, cpb_core_get_state, \
                   cpb_core_confirm_store and cpb_core_wipe",
        strength: Strength::Required,
    };
    let observed = format!("role {role:?}; wipe {:?}; later calls {later:?}", wiped.status);
    let held = role == cpb_role::CPB_ROLE_STOPPED
        && wiped.is_ok()
        && later.iter().all(|(_, status)| *status == cpb_status::CPB_STATUS_WRONG_STATE);
    check(&world, claim, &observed, held)
}

/// `cpb_core_init` refuses memory one byte smaller than `cpb_core_memory_size` gave with
/// `CPB_STATUS_MEMORY_TOO_SMALL`, and memory of that size one byte off `CPB_MEMORY_ALIGNMENT` with
/// `CPB_STATUS_MISALIGNED_MEMORY`; given what it asked for, it makes the core.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_core_is_made_only_in_memory_it_asked_for() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/start.rs::a_core_is_made_only_in_memory_it_asked_for";
    let mut world = World::new(SEED);
    let position = world.add_device("device", DeviceConfig::new(life_cycle_suite()));
    let device = world.devices.get_mut(position).ok_or("no such device")?;
    let short = device.init_refused(UnfitMemory::OneByteShort)?.status;
    let shifted = device.init_refused(UnfitMemory::OffItsAlignment)?.status;
    let made = device.power_on()?.status;
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 2.2, A.4",
        expected: "cpb_core_init returns CPB_STATUS_MEMORY_TOO_SMALL for memory one byte smaller than \
                   cpb_core_memory_size gave, CPB_STATUS_MISALIGNED_MEMORY for memory one byte off \
                   CPB_MEMORY_ALIGNMENT, and CPB_STATUS_OK for the memory it asked for",
        strength: Strength::Required,
    };
    let observed = format!("one byte short {short:?}; one byte off the alignment {shifted:?}; as asked {made:?}");
    let held = short == cpb_status::CPB_STATUS_MEMORY_TOO_SMALL
        && shifted == cpb_status::CPB_STATUS_MISALIGNED_MEMORY
        && made == cpb_status::CPB_STATUS_OK;
    check(&world, claim, &observed, held)
}

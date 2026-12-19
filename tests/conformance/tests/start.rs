// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The start of a core (api.md 3.1 and 5.2, format 15).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::{Claim, Failure, LIFE_CYCLE_SUITE, Strength, check};
use cpb_simulator::storage::Operation;
use cpb_simulator::{DeviceConfig, Participant, Start, World};
use cpb_sys::{cpb_event_kind, cpb_record_kind};

/// The seed of every run in this file.
const SEED: u64 = 0x5354_4152_5431;

fn session_started(world: &World, participant: Participant) -> bool {
    world.events_of(participant).iter().any(|event| event.kind == cpb_event_kind::CPB_EVENT_SESSION_STARTED)
}

fn holds_boot_count_write(world: &World, position: usize) -> bool {
    world.devices.get(position).is_some_and(|device| {
        device.store.pending().iter().any(|pending| {
            pending.name.kind == cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0
                && matches!(pending.operation, Operation::Write(_))
        })
    })
}

/// A new device in its first session: until the application confirms the record of the boot count
/// and the random seed, the core announces nothing; once it confirms it, the core announces the
/// session.
///
/// Requirement: F-036
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn session_is_announced_only_after_boot_count_is_stored() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/start.rs::session_is_announced_only_after_boot_count_is_stored";
    let mut world = World::new(SEED);
    let device = world.add_device("new device", DeviceConfig::new(LIFE_CYCLE_SUITE));
    let participant = Participant::Device(device);
    let prepared = world.prepare_device(device, Start { generate_key: Some(LIFE_CYCLE_SUITE), ..Start::default() })?;
    let ready = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 3.1",
        expected: "every call of steps 1 to 3 returns CPB_STATUS_OK",
        strength: Strength::Required,
    };
    check(&world, ready, &format!("{} returned {:?}", prepared.function, prepared.status), prepared.is_ok())?;

    world.store_policy.hold = true;
    let started = world.start_session(device)?;
    let held = holds_boot_count_write(&world, device);
    let quiet = world.network.is_empty() && !session_started(&world, participant);
    let before = Claim {
        test: TEST,
        requirements: &["F-036"],
        section: "api.md 3.1, 5.2; format 15",
        expected: "cpb_core_start_session returns CPB_STATUS_OK and asks to write CPB_RECORD_BOOT_COUNT_AND_SEED; \
                   nothing is sent and CPB_EVENT_SESSION_STARTED does not come before the write is confirmed",
        strength: Strength::Required,
    };
    let observed = format!(
        "start returned {:?}; boot count write asked: {held}; messages sent: {}; session started: {}",
        started.status,
        world.network.len(),
        session_started(&world, participant)
    );
    check(&world, before, &observed, started.is_ok() && held && quiet)?;

    world.answer_held_stores(device)?;
    let after = Claim {
        test: TEST,
        requirements: &["F-036"],
        section: "api.md 3.1",
        expected: "once the write is confirmed, a message is sent and CPB_EVENT_SESSION_STARTED comes",
        strength: Strength::Required,
    };
    let announced = !world.network.is_empty() && session_started(&world, participant);
    let observed =
        format!("messages sent: {}; session started: {}", world.network.len(), session_started(&world, participant));
    check(&world, after, &observed, announced)
}

/// The power fails after the core asked to write the boot count and before the application
/// confirmed it; the record is then the old one or the new one. The device starts again from the
/// records it holds and announces a session.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn restart_after_power_loss_before_confirmation_announces_session() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/start.rs::restart_after_power_loss_before_confirmation_announces_session";
    let mut world = World::new(SEED);
    let device = world.add_device("device", DeviceConfig::new(LIFE_CYCLE_SUITE));
    let participant = Participant::Device(device);
    world.prepare_device(device, Start { generate_key: Some(LIFE_CYCLE_SUITE), ..Start::default() })?;
    world.store_policy.hold = true;
    world.start_session(device)?;
    world.lose_power(device)?;
    world.store_policy.hold = false;
    let restarted = world.start_device(device, Start::default())?;
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 5.2",
        expected: "after a restart before the confirmation, the core continues from the record it is given, \
                   old or new: the start returns CPB_STATUS_OK and CPB_EVENT_SESSION_STARTED comes",
        strength: Strength::Required,
    };
    let observed = format!(
        "{} returned {:?}; session started: {}",
        restarted.function,
        restarted.status,
        session_started(&world, participant)
    );
    check(&world, claim, &observed, restarted.is_ok() && session_started(&world, participant))
}

/// After `cpb_core_wipe`, every later call on the core returns `CPB_STATUS_WRONG_STATE` (api.md
/// 3.4). The stub passes this test too.
#[test]
fn wiped_core_answers_wrong_state() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/start.rs::wiped_core_answers_wrong_state";
    let mut world = World::new(SEED);
    let device = world.add_device("device", DeviceConfig::new(LIFE_CYCLE_SUITE));
    let core = world.devices.get_mut(device).ok_or("the device was not added")?;
    let made = core.power_on()?;
    let (wiped, _) = core.wipe()?;
    let (again, _) = core.wipe()?;
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 3.4",
        expected: "cpb_core_init and cpb_core_wipe return CPB_STATUS_OK; a later cpb_core_wipe returns \
                   CPB_STATUS_WRONG_STATE",
        strength: Strength::Required,
    };
    let observed = format!("init {:?}, wipe {:?}, second wipe {:?}", made.status, wiped.status, again.status);
    let held = made.is_ok() && wiped.is_ok() && again.status == cpb_sys::cpb_status::CPB_STATUS_WRONG_STATE;
    check(&world, claim, &observed, held)
}

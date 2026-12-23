// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The random seed of a device (format 15, Randomness and secrets; api.md 2.5).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::{new_device, state_of, step_ok};
use cpb_conformance::observe::holds_record;
use cpb_conformance::{Claim, Failure, Strength, check, life_cycle_suite};
use cpb_simulator::{DeviceConfig, Participant, Start, World};
use cpb_sys::{CPB_MIN_ENTROPY_LENGTH, cpb_key_location, cpb_record_kind, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x5345_4544_3135;

/// No random input from the platform: a device without a random number generator of its own.
const NO_RANDOM_INPUT: usize = 0;
/// The byte that is missing from the least a first random seed is made from.
const ONE_BYTE: usize = 1;

/// A new device whose application gives no random bytes holds no random seed: asked to make its
/// device key, the core makes none, asks to store nothing and sends nothing. Once the application
/// gives `CPB_MIN_ENTROPY_LENGTH` random bytes, the same call makes the key.
///
/// Requirement: F-037
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_device_without_a_random_seed_makes_no_key() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/seed.rs::a_device_without_a_random_seed_makes_no_key";
    let mut world = World::new(SEED);
    let device = world.add_device("device without a generator", DeviceConfig::new(life_cycle_suite()));
    let refused = world.prepare_device(
        device,
        Start { entropy: NO_RANDOM_INPUT, generate_key: Some(life_cycle_suite()), ..Start::default() },
    )?;
    let core = world.devices.get(device).ok_or("the device was not added")?;
    let nothing_stored = core.store.is_empty() && core.store.pending().is_empty();
    let nothing_sent = world.network.is_empty();
    let claim = Claim {
        test: TEST,
        requirements: &["F-037"],
        section: "format 15; api.md 2.5",
        expected: "with no random seed and no random bytes, cpb_core_generate_device_key returns \
                   CPB_STATUS_NEEDS_ENTROPY; the core asks to store no record and sends nothing",
        strength: Strength::Required,
    };
    let observed = format!(
        "{} returned {:?}; records stored or asked: {}; messages sent: {}",
        refused.function,
        refused.status,
        !nothing_stored,
        world.network.len()
    );
    let needs_entropy =
        refused.function == "cpb_core_generate_device_key" && refused.status == cpb_status::CPB_STATUS_NEEDS_ENTROPY;
    check(&world, claim, &observed, needs_entropy && nothing_stored && nothing_sent)?;

    let bytes = world.random().bytes(CPB_MIN_ENTROPY_LENGTH as usize);
    let core = world.devices.get_mut(device).ok_or("the device was not added")?;
    let given = core.add_entropy(&bytes)?;
    let made = world.make_device_key(device, life_cycle_suite())?;
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 2.5",
        expected: "after CPB_MIN_ENTROPY_LENGTH random bytes, cpb_core_add_entropy returns CPB_STATUS_OK and \
                   cpb_core_generate_device_key, made again once the record of the random seed is confirmed, \
                   returns CPB_STATUS_OK",
        strength: Strength::Required,
    };
    let observed =
        format!("{} returned {:?}; {} returned {:?}", given.function, given.status, made.function, made.status);
    check(&world, claim, &observed, given.is_ok() && made.is_ok())
}

/// A device without a random number generator of its own runs on the random seed it holds: after
/// its first start, which had random bytes, it starts again with none and begins a session. As a
/// new device it announces neither session (format C.3): a session begins when its boot count is
/// raised and written.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_device_with_a_random_seed_starts_without_random_input() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/seed.rs::a_device_with_a_random_seed_starts_without_random_input";
    let mut world = World::new(SEED);
    let device = world.add_device("device given its seed when made", DeviceConfig::new(life_cycle_suite()));
    let participant = Participant::Device(device);
    let first = world.start_device(device, Start { generate_key: Some(life_cycle_suite()), ..Start::default() })?;
    let first_count = state_of(&mut world, device)?.boot_count;
    let ready = Claim {
        test: TEST,
        requirements: &[],
        section: "api.md 3.1",
        expected: "the first start with random bytes returns CPB_STATUS_OK",
        strength: Strength::Required,
    };
    check(&world, ready, &format!("{} returned {:?}", first.function, first.status), first.is_ok())?;

    world.lose_power(device)?;
    let mark = world.mark();
    let again = world.start_device(device, Start { entropy: NO_RANDOM_INPUT, ..Start::default() })?;
    let count = state_of(&mut world, device)?.boot_count;
    let written = world.writes_since(participant, mark);
    let sent = world.sent_since(participant, mark).len();
    let claim = Claim {
        test: TEST,
        requirements: &[],
        section: "format 15, C.3; api.md 2.5",
        expected: "a device that holds its random seed starts with no random bytes: the start returns \
                   CPB_STATUS_OK, the record of the boot count and the random seed is written, the boot count \
                   is larger than after the first start, and the new device sends nothing",
        strength: Strength::Required,
    };
    let observed = format!(
        "{} returned {:?}; writes answered {written:?}; boot count {first_count} then {count}; messages sent: {sent}",
        again.function, again.status
    );
    let raised = count > first_count;
    check(&world, claim, &observed, again.is_ok() && written.iter().any(|made| *made) && raised && sent == 0)
}

/// A core that holds no random seed makes its first one from `CPB_MIN_ENTROPY_LENGTH` random bytes,
/// in however many calls they come, and from none fewer: with one byte missing it makes no device
/// key and asks to store nothing, and with that byte it makes the key.
///
/// Requirement: F-037
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn the_first_random_seed_takes_the_whole_minimum_in_any_parts() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/seed.rs::the_first_random_seed_takes_the_whole_minimum_in_any_parts";
    const MINIMUM: usize = CPB_MIN_ENTROPY_LENGTH as usize;
    const HALF: usize = MINIMUM / 2;
    for parts in [[MINIMUM - ONE_BYTE, ONE_BYTE], [HALF, MINIMUM - HALF]] {
        let mut world = World::new(SEED);
        let device = world.add_device("device without a generator", DeviceConfig::new(life_cycle_suite()));
        let call = world.prepare_device(device, Start { entropy: NO_RANDOM_INPUT, ..Start::default() })?;
        let mut observed = vec![format!("{} returned {:?}", call.function, call.status)];
        let mut held = call.is_ok();
        let mut given = 0usize;
        for part in parts {
            let bytes = world.random().bytes(part);
            let core = world.devices.get_mut(device).ok_or("the device was not added")?;
            let taken = core.add_entropy(&bytes)?;
            given += part;
            let made = world.make_device_key(device, life_cycle_suite())?;
            let store = &world.devices.get(device).ok_or("the device was not added")?.store;
            let nothing_stored = store.is_empty() && store.pending().is_empty();
            observed.push(format!(
                "{part} bytes more, {given} in all: {:?}, then {} {:?}, nothing stored {nothing_stored}",
                taken.status, made.function, made.status
            ));
            held &= taken.is_ok()
                && if given < MINIMUM {
                    made.status == cpb_status::CPB_STATUS_NEEDS_ENTROPY && nothing_stored
                } else {
                    made.is_ok() && !nothing_stored
                };
        }
        let expected = format!(
            "random bytes given in parts of {parts:?}: every cpb_core_add_entropy returns CPB_STATUS_OK; after the \
             first part cpb_core_generate_device_key returns CPB_STATUS_NEEDS_ENTROPY and nothing is stored, after \
             the second, which makes {MINIMUM} bytes, it returns CPB_STATUS_OK"
        );
        let claim = Claim {
            test: TEST,
            requirements: &["F-037"],
            section: "format 15; api.md 2.5, A.1, A.4",
            expected: &expected,
            strength: Strength::Required,
        };
        check(&world, claim, &observed.join("; "), held)?;
    }
    Ok(())
}

/// A device whose device key is outside the core and which holds no random seed begins no session:
/// `cpb_core_start_session`, which makes the first session key pair and a new random seed, gives
/// `CPB_STATUS_NEEDS_ENTROPY`, and once the random bytes are given it begins the session.
///
/// Requirement: F-037
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_device_without_a_random_seed_begins_no_session() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/seed.rs::a_device_without_a_random_seed_begins_no_session";
    let suite = life_cycle_suite();
    let mut world = World::new(SEED);
    let key_owner = new_device(&mut world, TEST, "device whose key is given", suite)?;
    let key = world.device_key(key_owner)?;
    let mut config = DeviceConfig::new(suite);
    config.device_key_location = cpb_key_location::CPB_KEY_EXTERNAL;
    let device = world.add_device("device with its key outside", config);
    let call = world.prepare_device(device, Start { entropy: NO_RANDOM_INPUT, ..Start::default() })?;
    step_ok(&world, TEST, "api.md 3.1", call)?;
    let call = world.set_external_device_key(device, suite, &key)?;
    step_ok(&world, TEST, "api.md 3.1, 5.4", call)?;
    let mark = world.mark();
    let refused = world.start_session(device)?;
    let counted = holds_record(&world, device, cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED);
    let sent = world.sent_since(Participant::Device(device), mark).len();
    let bytes = world.random().bytes(CPB_MIN_ENTROPY_LENGTH as usize);
    let core = world.devices.get_mut(device).ok_or("the device was not added")?;
    let given = core.add_entropy(&bytes)?;
    let started = world.start_session(device)?;
    let counted_then = holds_record(&world, device, cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED);
    let claim = Claim {
        test: TEST,
        requirements: &["F-037"],
        section: "format 15; api.md 2.5, 3.1, A.4",
        expected: "with no random seed and no random bytes, cpb_core_start_session returns CPB_STATUS_NEEDS_ENTROPY, \
                   keeps no CPB_RECORD_BOOT_COUNT_AND_SEED and sends nothing; after CPB_MIN_ENTROPY_LENGTH random \
                   bytes it returns CPB_STATUS_OK and keeps that record",
        strength: Strength::Required,
    };
    let observed = format!(
        "start {:?}, record kept {counted}, messages sent {sent}; random bytes {:?}; start {:?}, record kept \
         {counted_then}",
        refused.status, given.status, started.status
    );
    let held = refused.status == cpb_status::CPB_STATUS_NEEDS_ENTROPY
        && !counted
        && sent == 0
        && given.is_ok()
        && started.is_ok()
        && counted_then;
    check(&world, claim, &observed, held)
}

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The random seed of a device (format 15, Randomness and secrets; api.md 2.5).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::group::state_of;
use cpb_conformance::{Claim, Failure, Strength, check, life_cycle_suite};
use cpb_simulator::{DeviceConfig, Participant, Start, World};
use cpb_sys::{CPB_MIN_ENTROPY_LENGTH, cpb_status};

/// The seed of every run in this file.
const SEED: u64 = 0x5345_4544_3135;

/// No random input from the platform: a device without a random number generator of its own.
const NO_RANDOM_INPUT: usize = 0;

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

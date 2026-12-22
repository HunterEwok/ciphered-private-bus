// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! One seed repeats a run (api.md 4.2, 11.3): the same calls, outputs and records, whatever the
//! library. The stub passes these tests too.

use cpb_simulator::{Call, DeviceConfig, Start, World};
use cpb_sys::{cpb_cipher_suite, cpb_status, cpb_suite_lengths};

/// The seed of the runs compared.
const SEED: u64 = 0x5345_4544;
/// A different seed.
const OTHER_SEED: u64 = 0x4F_5448_4552;
/// Devices in each run.
const DEVICES: usize = 3;
/// Steps of each run at most.
const STEPS: usize = 1000;
/// One device in this many loses power after its start.
const POWER_LOSS_ONE_IN: u64 = 2;

/// Whether the library supports a suite, as `cpb_get_suite_lengths` says.
fn supports(suite: cpb_cipher_suite) -> bool {
    let mut lengths = cpb_suite_lengths {
        struct_size: u32::try_from(size_of::<cpb_suite_lengths>()).unwrap_or(u32::MAX),
        ..Default::default()
    };
    // SAFETY: the structure is valid for writing during the call; the function keeps nothing.
    (unsafe { cpb_sys::cpb_get_suite_lengths(suite, &raw mut lengths) }) == cpb_status::CPB_STATUS_OK
}

/// A run: devices started, some of them losing power once and starting again, then the network
/// and the time run to the end. The devices use the first suite the library supports; with one,
/// every start succeeds, so that the runs compared hold what a core does. The stub supports none.
fn run(seed: u64) -> Result<World, String> {
    let mut world = World::new(seed);
    let supported = cpb_cipher_suite::ALL.into_iter().find(|suite| supports(*suite));
    let suite = supported.unwrap_or(cpb_cipher_suite::CPB_CIPHER_SUITE_P256_CHACHA20POLY1305_SHA256);
    let started = |call: Call| {
        if supported.is_none() || call.is_ok() { Ok(()) } else { Err(format!("a device did not start: {call:?}")) }
    };
    for index in 0..DEVICES {
        let position = world.add_device(&format!("device {index}"), DeviceConfig::new(suite));
        started(world.start_device(position, Start { generate_key: Some(suite), ..Start::default() })?)?;
        if world.random().chance(1, POWER_LOSS_ONE_IN) {
            world.lose_power(position)?;
            started(world.start_device(position, Start::default())?)?;
        }
    }
    world.run(STEPS)?;
    Ok(world)
}

#[test]
fn same_seed_gives_same_history() -> Result<(), String> {
    let first = run(SEED)?;
    let second = run(SEED)?;
    assert_eq!(first.describe(), second.describe());
    for (one, other) in first.devices.iter().zip(&second.devices) {
        let records: Vec<_> = one.store.records().collect();
        let other_records: Vec<_> = other.store.records().collect();
        assert_eq!(records, other_records, "records of {}", one.name);
    }
    Ok(())
}

#[test]
fn seed_is_in_history() -> Result<(), String> {
    let world = run(OTHER_SEED)?;
    assert!(world.describe().starts_with(&format!("seed {OTHER_SEED}\n")));
    Ok(())
}

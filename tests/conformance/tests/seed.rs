// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The random seed of a device (format 15, Randomness and secrets; api.md 2.5).

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test of the bus fails only through a result line, whose text is at the level of the interface"
)]

use cpb_conformance::catalog::{bootstrap_with_registered_code, short_code_suites, skip_without_short_code};
use cpb_conformance::group::{bootstrap_with_host_code, hosted_group, new_device, state_of, step, step_ok};
use cpb_conformance::observe::holds_record;
use cpb_conformance::{Claim, Failure, Strength, check, fail_if_any, life_cycle_suite, record};
use cpb_simulator::device::{Device, StoreRequest};
use cpb_simulator::storage::{AfterPowerLoss, Operation, RecordName, RecordStore};
use cpb_simulator::{DeviceConfig, Participant, Start, World};
use cpb_sys::{
    CPB_MIN_ENTROPY_LENGTH, CPB_MIN_PBKDF_ITERATIONS, cpb_cipher_suite, cpb_key_location, cpb_record_kind, cpb_status,
};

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

/// Why a new device holds its random seed and no device key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SeedAlone {
    /// It has no random number generator of its own: its maker ran the core once with random bytes, up to the
    /// record of the random seed.
    GivenByItsMaker,
    /// Its power failed between the write of the random seed and that of the device key.
    LeftByAPowerLoss,
}

/// Where the device key is that the device then gets.
const KEY_LOCATIONS: [cpb_key_location; 2] = [cpb_key_location::CPB_KEY_IN_LIBRARY, cpb_key_location::CPB_KEY_EXTERNAL];

/// The records of a device that holds its first random seed alone, for the reason `why`.
fn seed_alone(world: &mut World, test: &str, suite: cpb_cipher_suite, why: SeedAlone) -> Result<RecordStore, Failure> {
    let device = world.add_device("device that wrote its random seed", DeviceConfig::new(suite));
    let prepared = world.prepare_device(device, Start::default())?;
    step_ok(world, test, "api.md 3.1", prepared)?;
    let _ = world.devices.get_mut(device).ok_or("no such device")?.generate_device_key(suite)?;
    world.settle(Participant::Device(device))?;
    if why == SeedAlone::LeftByAPowerLoss {
        world.store_policy.hold = true;
        let made = world.make_device_key(device, suite)?;
        world.store_policy.hold = false;
        step_ok(world, test, "api.md 2.5, 3.1", made)?;
    }
    world.lose_power_choosing(device, |_| AfterPowerLoss::Old)?;
    let records = world.devices.get(device).ok_or("no such device")?.store.clone();
    let kinds: Vec<u32> = records.names().iter().map(|name| name.kind).collect();
    step(
        world,
        test,
        "api.md 2.5, 5.2",
        "the first cpb_core_generate_device_key of a new device has the random seed written before the device key",
        &format!("{why:?}: kinds of the records {kinds:?}"),
        kinds == [cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0],
    )?;
    Ok(records)
}

/// A device that started as `start` says, got nothing but `records` back, and then its key: made in the core, or
/// `key` from outside. Gives the device and the last call.
fn gets_a_key(
    world: &mut World,
    test: &str,
    suite: cpb_cipher_suite,
    (records, start): (&RecordStore, Start),
    (location, key): (cpb_key_location, &[u8]),
) -> Result<(usize, cpb_status), Failure> {
    let mut config = DeviceConfig::new(suite);
    config.device_key_location = location;
    let device = world.add_device("device without a key", config);
    world.restore_records(device, records)?;
    let prepared = world.prepare_device(device, start)?;
    step_ok(world, test, "api.md 3.1, 5.2", prepared)?;
    let given = give_a_key(world, device, suite, (location, key))?;
    Ok((device, given))
}

/// The call that gives a device its key: made in the core, or `key` from outside.
fn give_a_key(
    world: &mut World,
    device: usize,
    suite: cpb_cipher_suite,
    (location, key): (cpb_key_location, &[u8]),
) -> Result<cpb_status, Failure> {
    let call = if location == cpb_key_location::CPB_KEY_EXTERNAL {
        world.set_external_device_key(device, suite, key)?
    } else {
        world.make_device_key(device, suite)?
    };
    Ok(call.status)
}

/// How a device starts that holds its seed for the reason `why`: without random bytes where it has no generator.
fn starts_as(why: SeedAlone) -> Start {
    match why {
        SeedAlone::GivenByItsMaker => Start { entropy: NO_RANDOM_INPUT, ..Start::default() },
        SeedAlone::LeftByAPowerLoss => Start::default(),
    }
}

/// A device that holds its first random seed and no device key is new: once it got that record back, it makes its
/// key, or takes the one held outside, and starts, then and again from its records, as the device with that key.
/// With the key in the core it is bootstrapped. The call that gives the key takes the records, so none is given back
/// after it.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_device_with_its_random_seed_alone_gets_its_key_and_starts() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/seed.rs::a_new_device_with_its_random_seed_alone_gets_its_key_and_starts";
    const START_OF_RECORD: u64 = 0;
    let suite = life_cycle_suite();
    for why in [SeedAlone::GivenByItsMaker, SeedAlone::LeftByAPowerLoss] {
        for location in KEY_LOCATIONS {
            let mut world = World::new(SEED);
            let key_owner = new_device(&mut world, TEST, "device whose key is given", suite)?;
            let key = world.device_key(key_owner)?;
            let records = seed_alone(&mut world, TEST, suite, why)?;
            let (device, given) = gets_a_key(&mut world, TEST, suite, (&records, starts_as(why)), (location, &key))?;
            let started = world.start_session(device)?.status;
            let ok = cpb_status::CPB_STATUS_OK;
            let claim = Claim {
                test: TEST,
                requirements: &[],
                section: "format 15; api.md 2.5, 3.1, 5.2, 5.4",
                expected: "a device that got back the record of its random seed alone is new: \
                           cpb_core_generate_device_key, made again once the new random seed is written, or \
                           cpb_core_set_external_device_key returns CPB_STATUS_OK, without random bytes too, and so \
                           does cpb_core_start_session",
                strength: Strength::Required,
            };
            let observed = format!("{why:?}, {location:?}: the key {given:?}, the start {started:?}");
            check(&world, claim, &observed, given == ok && started == ok)?;

            let (late, given) = gets_a_key(&mut world, TEST, suite, (&records, starts_as(why)), (location, &key))?;
            let name = RecordName { kind: cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0, index: 0 };
            let bytes = records.get(name).ok_or("no random seed")?.bytes.clone();
            let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            let core = world.devices.get_mut(late).ok_or("no such device")?;
            let further = core.load_record_part(name, length, START_OF_RECORD, &bytes)?.status;
            let claim = Claim {
                section: "api.md 3.1, 5.2, A.1",
                expected: "the call that gives a new device its key takes the records given back: \
                           cpb_core_load_record after it returns CPB_STATUS_WRONG_STATE",
                ..claim
            };
            let observed = format!("{why:?}, {location:?}: the key {given:?}, a record after it {further:?}");
            check(&world, claim, &observed, given == ok && further == cpb_status::CPB_STATUS_WRONG_STATE)?;

            let had = world.device_key(device)?;
            world.lose_power(device)?;
            let prepared = world.prepare_device(device, starts_as(why))?;
            step_ok(&world, TEST, "api.md 3.1, 5.2", prepared)?;
            let another = give_a_key(&mut world, device, suite, (location, &key))?;
            let again = world.start_session(device)?.status;
            let kept = world.device_key(device)?;
            let claim = Claim {
                section: "api.md 3.1, 5.2, 5.4, A.3, A.4",
                expected: "started again from its records, one of which is that of its device key, made in the core or \
                           held outside, the device has the same key: a call that gives it one returns \
                           CPB_STATUS_WRONG_STATE, and cpb_core_start_session CPB_STATUS_OK",
                ..claim
            };
            let is_same = kept == had;
            let observed =
                format!("{why:?}, {location:?}: another key {another:?}, the start {again:?}, the same key {is_same}");
            check(&world, claim, &observed, another == cpb_status::CPB_STATUS_WRONG_STATE && again == ok && is_same)?;
            if location == cpb_key_location::CPB_KEY_IN_LIBRARY {
                let group = hosted_group(&mut world, TEST, suite)?;
                bootstrap_with_host_code(&mut world, TEST, &group, device, b"device with its key")?;
            }
        }
    }
    Ok(())
}

/// What the maker of a device wrote with the registration of the short code it printed on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Beside {
    /// The first random seed: the device has no random number generator of its own.
    ARandomSeed,
    /// Nothing: the device has one.
    Nothing,
}

/// The records of a device whose short code is printed, as its maker writes them, and the digits of the code. The
/// registration is that of a code made on a device of the maker: it names neither the device nor its key.
fn with_a_printed_code(
    world: &mut World,
    test: &str,
    suite: cpb_cipher_suite,
    beside: Beside,
) -> Result<(RecordStore, String), Failure> {
    let mut records = match beside {
        Beside::ARandomSeed => seed_alone(world, test, suite, SeedAlone::GivenByItsMaker)?,
        Beside::Nothing => RecordStore::new(),
    };
    let maker = new_device(world, test, "device of the maker", suite)?;
    let (call, digits) = world.issue_short_code(maker, CPB_MIN_PBKDF_ITERATIONS)?;
    step_ok(world, test, "api.md 7.3", call)?;
    let name = RecordName { kind: cpb_record_kind::CPB_RECORD_SHORT_CODE_REGISTRATION.0, index: 0 };
    let holder = world.devices.get(maker).ok_or("no such device")?;
    records.put(name, holder.store.get(name).ok_or("no registration of the short code")?.clone());
    Ok((records, digits))
}

/// A device whose short code is printed holds the registration of the code before it has a key, with its first
/// random seed or without one: it is new, makes its key or takes the one held outside, and starts. With the key
/// in the core it is bootstrapped with the printed code.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn a_new_device_with_a_printed_code_gets_its_key_and_is_bootstrapped() -> Result<(), Failure> {
    const TEST: &str =
        "tests/conformance/tests/seed.rs::a_new_device_with_a_printed_code_gets_its_key_and_is_bootstrapped";
    let suites = short_code_suites();
    if suites.is_empty() {
        return skip_without_short_code(SEED, TEST);
    }
    let kinds = [(Beside::ARandomSeed, NO_RANDOM_INPUT), (Beside::Nothing, Start::default().entropy)];
    let cases = suites.into_iter().flat_map(|suite| kinds.map(|kind| (suite, kind)));
    for (suite, (beside, entropy)) in cases {
        for location in KEY_LOCATIONS {
            let mut world = World::new(SEED);
            let group = hosted_group(&mut world, TEST, suite)?;
            let key_owner = new_device(&mut world, TEST, "device whose key is given", suite)?;
            let key = world.device_key(key_owner)?;
            let (records, digits) = with_a_printed_code(&mut world, TEST, suite, beside)?;
            let start = Start { entropy, ..Start::default() };
            let (device, given) = gets_a_key(&mut world, TEST, suite, (&records, start), (location, &key))?;
            let started = world.start_session(device)?.status;
            let ok = cpb_status::CPB_STATUS_OK;
            let claim = Claim {
                test: TEST,
                requirements: &[],
                section: "format 8.6; api.md 2.5, 3.1, 5.2, 7.3",
                expected: "a device that got back the registration of its printed short code, with its first random \
                           seed or without one, and no device key is new: cpb_core_generate_device_key, made again \
                           once a new random seed is written, or cpb_core_set_external_device_key returns \
                           CPB_STATUS_OK, and so does cpb_core_start_session",
                strength: Strength::Required,
            };
            let observed =
                format!("{suite:?}, beside it {beside:?}, {location:?}: the key {given:?}, the start {started:?}");
            check(&world, claim, &observed, given == ok && started == ok)?;
            if location == cpb_key_location::CPB_KEY_IN_LIBRARY {
                world.settle(Participant::Device(device))?;
                bootstrap_with_registered_code(&mut world, TEST, &group, (device, &digits), b"device with a label")?;
            }
        }
    }
    Ok(())
}

/// When a device asks to write its random seed.
#[derive(Clone, Copy, Debug)]
enum SeedWrite {
    /// The first of a new device, for its device key.
    TheFirst,
    /// That of a startup that holds the seed of the one before.
    OfAStartup,
}

/// The number that the platform of these tests gives for a write that failed.
const WRITE_FAILED: i32 = 5;

/// The record of the boot count and the random seed that the core asks to write now, with the number of the
/// request; no other request may wait.
fn seed_to_write(world: &mut World, device: usize) -> Result<(u32, Vec<u8>), Failure> {
    let stores = world.devices.get_mut(device).ok_or("the device was not added")?.poll_stores()?;
    match stores.as_slice() {
        [StoreRequest { store_id, name, operation: Operation::Write(record) }]
            if name.kind == cpb_record_kind::CPB_RECORD_BOOT_COUNT_AND_SEED.0 =>
        {
            Ok((*store_id, record.bytes.clone()))
        }
        _ => Err(Failure::from(format!("the core asked to store {} records, not its seed alone", stores.len()))),
    }
}

/// The seeds that a device asks to write before and after the first write fails, where its application gives
/// `while_it_waits` between the request and its answer. Two runs differ in those bytes alone.
fn seeds_around_a_failed_write(
    test: &str,
    write: SeedWrite,
    while_it_waits: &[u8],
) -> Result<(World, [Vec<u8>; 2]), Failure> {
    let suite = life_cycle_suite();
    let mut world = World::new(SEED);
    let device = world.add_device("device whose seed is not written", DeviceConfig::new(suite));
    if matches!(write, SeedWrite::OfAStartup) {
        let call = world.start_device(device, Start { generate_key: Some(suite), ..Start::default() })?;
        step_ok(&world, test, "api.md 3.1", call)?;
        world.lose_power(device)?;
    }
    let call = world.prepare_device(device, Start::default())?;
    step_ok(&world, test, "api.md 3.1", call)?;
    let now = world.now;
    let needs_the_seed = |core: &mut Device| match write {
        SeedWrite::TheFirst => core.generate_device_key(suite),
        SeedWrite::OfAStartup => core.start_session(now),
    };
    let core = world.devices.get_mut(device).ok_or("the device was not added")?;
    needs_the_seed(core)?;
    let (store_id, first) = seed_to_write(&mut world, device)?;
    let core = world.devices.get_mut(device).ok_or("the device was not added")?;
    let given = core.add_entropy(while_it_waits)?;
    core.store.fail(store_id);
    let told = core.confirm_store(store_id, false, WRITE_FAILED)?;
    needs_the_seed(core)?;
    step_ok(&world, test, "api.md 2.5", given)?;
    step_ok(&world, test, "api.md 5.2", told)?;
    let (_, second) = seed_to_write(&mut world, device)?;
    Ok((world, [first, second]))
}

/// The random bytes that the application gives while the record of a random seed waits are not lost when that
/// write fails: the seed that the core then asks to write is made with them too, since every byte that the
/// application has given goes into the seed. Of two devices alike in everything else, the second seeds differ with
/// those bytes, and are the same with the same bytes.
#[test]
#[ignore = "needs an implementation of include/cpb.h"]
fn random_bytes_given_while_a_seed_waits_go_into_the_next_one() -> Result<(), Failure> {
    const TEST: &str = "tests/conformance/tests/seed.rs::random_bytes_given_while_a_seed_waits_go_into_the_next_one";
    const BYTES: [u8; CPB_MIN_ENTROPY_LENGTH as usize] = [0xA5; CPB_MIN_ENTROPY_LENGTH as usize];
    const OTHER_BYTES: [u8; CPB_MIN_ENTROPY_LENGTH as usize] = [0x5A; CPB_MIN_ENTROPY_LENGTH as usize];
    let mut failed = Vec::new();
    for write in [SeedWrite::TheFirst, SeedWrite::OfAStartup] {
        let (_, [first, second]) = seeds_around_a_failed_write(TEST, write, &BYTES)?;
        let (_, [same_first, same_second]) = seeds_around_a_failed_write(TEST, write, &BYTES)?;
        let (world, [other_first, other_second]) = seeds_around_a_failed_write(TEST, write, &OTHER_BYTES)?;
        let is_alike = first == same_first && first == other_first && second == same_second;
        let is_mixed_in = second != other_second && second != first;
        let claim = Claim {
            test: TEST,
            requirements: &[],
            section: "api.md 2.5, 5.2",
            expected: "random bytes given while the record of the random seed waits, and whose write then fails, go \
                       into the random seed that the core asks to write next; devices given the same ask for the \
                       same records",
            strength: Strength::Required,
        };
        let observed = format!(
            "{write:?}: devices given the same bytes ask for the same records {is_alike}; with other bytes the \
             seed after the failed write is another one {}; it is another than the failed one {}",
            second != other_second,
            second != first
        );
        record(&world, claim, &observed, is_alike && is_mixed_in)?;
        failed.extend((!is_alike || !is_mixed_in).then_some(observed));
    }
    fail_if_any(TEST, SEED, &failed)
}

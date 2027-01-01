// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the life of the core (`api.md` 2.5, 3, 5.2, 9): a new device from its first
//! random bytes to its first session, a restart from its records, the records given back wrong,
//! failed writes, the boot count at its largest value, the log, and the wipe.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::config::{Config, Limits, MIN_QUEUED_OUTPUTS};
use super::events::Event;
use super::failure::SECTION_ARGUMENTS;
use super::log::LogRecord;
use super::names::{DiagnosticsMode, KeyLocation, LogLevel, RecordKind, Role, Rule, StopReason};
use super::random::MIN_ENTROPY_LENGTH;
use super::records::{BOOT_COUNT_AND_SEED_LENGTH, RECORD_HEADER_LENGTH};
use super::store::{StoreContent, StoreQueue, StoreSlot};
use super::unit_manage_support::{managed_group, managing_config, member_starts};
use super::unit_pipes_support::{DEVICES, FIRST, memories};
use super::unit_session_support::poll_message;
use super::unit_support::*;
use super::{Core, GivenRecords, Tables, TakenGroup};
use crate::codec::{AnyMessage, CipherSuite, LineIndex, Number};
use crate::crypto::{Signer, suite_crypto};
use crate::status::Status;

/// A byte of the application's random source in the tests.
const ENTROPY_BYTE: u8 = 0x5A;
/// Another byte, for a device whose random source gives other bytes.
const OTHER_ENTROPY_BYTE: u8 = 0xA5;
/// Random bytes a device key is made of in the suites where nearly every candidate is a key.
const RANDOM_INPUTS: u16 = 8;
/// The same where few candidates are keys: some of these inputs need more than 16 candidates.
const MANY_RANDOM_INPUTS: u16 = 256;
/// Each byte of the candidate in the middle of all candidates.
const MIDDLE_CANDIDATE_BYTE: u8 = 0x80;
/// A byte the memory is filled with before the core is made, to see what it leaves.
const FILL_BYTE: u8 = 0xEE;
/// Parts of a record given back, shorter than the limit of the lent parts.
const LOAD_PART: usize = 7;
/// One, by which a count or an offset moves.
const ONE: usize = 1;
/// A time of the tests, in milliseconds.
const NOW: u64 = 1_000;
/// A code of the platform for a failed write.
const PLATFORM_CODE: i32 = -5;
/// Offset of `boot_count` in the record of the boot count and the random seed.
const BOOT_COUNT_OFFSET: usize = RECORD_HEADER_LENGTH;
/// Bytes of `boot_count`.
const BOOT_COUNT_LENGTH: usize = 4;
/// A record kind value that names no record.
const UNKNOWN_KIND: u32 = 99;
/// A diagnostics mode value that names no mode.
const UNKNOWN_MODE: u32 = 7;
/// A store result value other than `CPB_STATUS_OK` and `CPB_STATUS_STORAGE_FAILED`.
const OTHER_RESULT: Status = Status::Internal;
/// An index other than the one record of its kind.
const OTHER_INDEX: u32 = 1;

/// The boot count a record of the boot count and the random seed holds.
fn boot_count_of(record: &Polled) -> u32 {
    let field = &record.bytes[BOOT_COUNT_OFFSET..BOOT_COUNT_OFFSET + BOOT_COUNT_LENGTH];
    u32::from_be_bytes(field.try_into().unwrap())
}

/// The records a new device keeps after its first startup: its device key and the boot count 1
/// with the random seed, made with the random bytes `entropy_byte`.
fn first_startup(entropy_byte: u8) -> (Polled, Polled) {
    let config = test_config();
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    let suite = first_suite();
    core.add_entropy(&entropy(entropy_byte)).unwrap();
    assert_eq!(core.generate_device_key(u32::from(suite.value())), Err(Status::SeedNotStored));
    let early_seed = store_next(&mut core);
    assert_eq!((early_seed.kind, boot_count_of(&early_seed)), (RecordKind::BootCountAndSeed, 0));
    core.generate_device_key(u32::from(suite.value())).unwrap();
    let key = store_next(&mut core);
    core.start_session(NOW).unwrap();
    let seed = store_next(&mut core);
    assert_eq!(boot_count_of(&seed), 1);
    assert!(poll_record(&mut core).is_none());
    (key, seed)
}

#[test]
fn a_device_key_comes_of_any_random_bytes_in_every_suite() {
    let config = test_config();
    for suite in built_suites() {
        let crypto = suite_crypto(suite).unwrap();
        // Where most candidates are no key, as on the curve of suite 0x0005, a key takes many draws.
        let lengths = crypto.private_lengths().signature(Signer::Device);
        let (mut private, mut public) = (vec![0; lengths.private_key], vec![0; suite.lengths().device_key]);
        let middle = vec![MIDDLE_CANDIDATE_BYTE; lengths.candidate];
        let few_are_keys = crypto.signature_key_pair(Signer::Device, &middle, &mut private, &mut public).is_err();
        let inputs = if few_are_keys { MANY_RANDOM_INPUTS } else { RANDOM_INPUTS };
        for input in 0..inputs {
            let mut random = entropy(ENTROPY_BYTE);
            random[..size_of_val(&input)].copy_from_slice(&input.to_be_bytes());
            let mut memory = Memory::new(&config, FILL_BYTE);
            let mut core = memory.core(config);
            core.add_entropy(&random).unwrap();
            let number = u32::from(suite.value());
            assert_eq!(core.generate_device_key(number), Err(Status::SeedNotStored));
            store_next(&mut core);
            assert_eq!(core.generate_device_key(number), Ok(()), "suite {number:#06x}, random bytes {input}");
        }
    }
}

#[test]
fn a_new_device_needs_48_random_bytes_and_a_stored_seed_before_its_key() {
    let config = test_config();
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    let suite = u32::from(first_suite().value());

    assert_eq!(core.start_session(NOW), Err(Status::WrongState), "no device key yet");
    assert_eq!(core.generate_device_key(suite), Err(Status::NeedsEntropy));
    let bytes = entropy(ENTROPY_BYTE);
    let (most, last) = bytes.split_at(MIN_ENTROPY_LENGTH - ONE);
    core.add_entropy(most).unwrap();
    assert_eq!(core.generate_device_key(suite), Err(Status::NeedsEntropy));
    assert!(poll_record(&mut core).is_none(), "nothing is queued without a seed");
    core.add_entropy(last).unwrap();

    // The first need makes the seed of this startup and queues its record; no key before it is stored.
    assert_eq!(core.generate_device_key(suite), Err(Status::SeedNotStored));
    let seed = poll_record(&mut core).unwrap();
    assert_eq!((seed.kind, seed.index, seed.version, seed.secret), (RecordKind::BootCountAndSeed, 0, 1, true));
    assert_eq!(seed.bytes.len(), BOOT_COUNT_AND_SEED_LENGTH);
    assert_eq!(core.generate_device_key(suite), Err(Status::SeedNotStored), "lent, not yet confirmed");
    assert!(poll_record(&mut core).is_none(), "the seed is queued once");
    core.confirm_store(seed.store_id, Status::Ok.value(), 0).unwrap();

    core.generate_device_key(suite).unwrap();
    let key = poll_record(&mut core).unwrap();
    assert_eq!((key.kind, key.secret), (RecordKind::DeviceKey, true));
    assert_eq!(core.generate_device_key(suite), Err(Status::WrongState), "one device key");
    core.confirm_store(key.store_id, Status::Ok.value(), 0).unwrap();
    assert_eq!(core.device_public_key().unwrap(), &key.bytes[key.bytes.len() - first_suite().lengths().device_key..]);

    core.start_session(NOW).unwrap();
    let session = store_next(&mut core);
    assert_eq!(boot_count_of(&session), 1);
    // One seed per startup: the second record holds the same working state with the next boot count.
    let state_offset = BOOT_COUNT_OFFSET + BOOT_COUNT_LENGTH;
    assert_eq!(session.bytes[state_offset..], seed.bytes[state_offset..]);
    assert_eq!(core.load_record(RecordKind::DeviceKey.value(), 0, 1, 0, &[0]), Err(Status::WrongState));
    let state = core.state();
    assert_eq!(
        (state.role, state.boot_count, state.stop_reason),
        (Role::Outside, Some(Number::FIRST), StopReason::None)
    );
    assert_eq!(usize::from(state.device.length()), first_suite().lengths().hash);
}

#[test]
fn a_restart_from_the_records_raises_the_boot_count_and_moves_the_seed_on() {
    let (key, seed) = first_startup(ENTROPY_BYTE);
    let restart = |entropy_given: Option<u8>| {
        let config = test_config();
        let mut memory = Memory::new(&config, FILL_BYTE);
        let mut core = memory.core(config);
        if let Some(byte) = entropy_given {
            core.add_entropy(&[byte]).unwrap();
        }
        load(&mut core, RecordKind::BootCountAndSeed, &seed.bytes, LOAD_PART).unwrap();
        load(&mut core, RecordKind::DeviceKey, &key.bytes, LOAD_PART).unwrap();
        core.start_session(NOW).unwrap();
        let next = store_next(&mut core);
        assert!(poll_record(&mut core).is_none(), "one write per startup");
        (core.device_public_key().unwrap().to_vec(), next)
    };
    let (public, next) = restart(None);
    assert_eq!(boot_count_of(&next), 2);
    let seed_in = |record: &Polled| record.bytes[BOOT_COUNT_OFFSET + BOOT_COUNT_LENGTH..].to_vec();
    assert_ne!(seed_in(&next), seed_in(&seed));
    // The same records and the same bytes give the same outputs (`api.md` 2.5, 11.3).
    assert_eq!(restart(None).1, next);
    // Bytes of the application change the seed, even one byte.
    assert_ne!(seed_in(&restart(Some(OTHER_ENTROPY_BYTE)).1), seed_in(&next));
    assert_eq!(public, key.bytes[key.bytes.len() - first_suite().lengths().device_key..]);
    // Two devices given other bytes get other seeds and other keys.
    let (other_key, other_seed) = first_startup(OTHER_ENTROPY_BYTE);
    assert_ne!(other_key.bytes, key.bytes);
    assert_ne!(seed_in(&other_seed), seed_in(&seed));
}

#[test]
fn a_group_copy_is_not_given_back_as_a_record() {
    let (key, _) = first_startup(ENTROPY_BYTE);
    let config = test_config();
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    let length = u64::try_from(key.bytes.len()).unwrap();
    let copy = RecordKind::GroupCopy.value();
    assert_eq!(core.load_record(copy, 0, length, 0, &key.bytes), Err(Status::InvalidArgument));
    // The call changes nothing: the records of the device are taken after it.
    load(&mut core, RecordKind::DeviceKey, &key.bytes, LOAD_PART).unwrap();
}

#[test]
fn records_given_back_wrong_are_refused_and_the_core_goes_no_further() {
    let (key, seed) = first_startup(ENTROPY_BYTE);
    let attempt = |kind: RecordKind, index: u32, bytes: &[u8]| {
        let config = test_config();
        let mut memory = Memory::new(&config, FILL_BYTE);
        let mut core = memory.core(config);
        let length = u64::try_from(bytes.len()).unwrap();
        let status = core.load_record(kind.value(), index, length, 0, bytes).err();
        let after = core.start_session(NOW).err();
        let record = core.last_error().copied();
        (status, after, record)
    };
    let refused = |status: Status, kind: RecordKind, index: u32, bytes: &[u8]| {
        let (got, after, record) = attempt(kind, index, bytes);
        assert_eq!(got, Some(status), "{kind:?} {}", bytes.len());
        assert_eq!(after, Some(Status::WrongState), "no step after a refused record");
        let record = record.unwrap();
        assert_eq!((record.status, record.level), (Status::WrongState, LogLevel::Error));
    };
    let invalid = Status::InvalidRecord;
    refused(invalid, RecordKind::DeviceKey, 0, &key.bytes[..key.bytes.len() - ONE]);
    let mut longer = key.bytes.clone();
    longer.push(0);
    refused(invalid, RecordKind::DeviceKey, 0, &longer);
    refused(invalid, RecordKind::BootCountAndSeed, 0, &key.bytes);
    refused(invalid, RecordKind::DeviceKey, OTHER_INDEX, &key.bytes);
    refused(invalid, RecordKind::Group, 0, &key.bytes);
    refused(invalid, RecordKind::ShortCodeRegistration, 0, &key.bytes);
    refused(invalid, RecordKind::DeviceKey, 0, &key.bytes[..RECORD_HEADER_LENGTH - ONE]);
    let mut later = seed.bytes.clone();
    later[RECORD_HEADER_LENGTH - ONE] = u8::MAX;
    refused(Status::RecordTooNew, RecordKind::BootCountAndSeed, 0, &later);
    // A later form is known from its header, whatever its length.
    let mut much_longer = later.clone();
    much_longer.resize(BOOT_COUNT_AND_SEED_LENGTH * LOAD_PART, 0);
    refused(Status::RecordTooNew, RecordKind::BootCountAndSeed, 0, &much_longer);
    let mut too_long = seed.bytes.clone();
    too_long.resize(BOOT_COUNT_AND_SEED_LENGTH * LOAD_PART, 0);
    refused(invalid, RecordKind::BootCountAndSeed, 0, &too_long);
    // A key whose public key is not the one its candidate makes.
    for position in [key.bytes.len() - ONE, key.bytes.len() - first_suite().lengths().device_key - ONE] {
        let mut changed = key.bytes.clone();
        changed[position] ^= u8::MAX;
        refused(invalid, RecordKind::DeviceKey, 0, &changed);
    }
}

#[test]
fn a_record_given_twice_or_parts_out_of_order_are_told_apart() {
    let (key, seed) = first_startup(ENTROPY_BYTE);
    let config = test_config();
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    let length = u64::try_from(key.bytes.len()).unwrap();
    let kind = RecordKind::DeviceKey.value();
    let (first, rest) = key.bytes.split_at(LOAD_PART);
    assert_eq!(
        core.load_record(kind, 0, length, u64::try_from(LOAD_PART).unwrap(), first),
        Err(Status::InvalidArgument)
    );
    core.load_record(kind, 0, length, 0, first).unwrap();
    // A part out of order, past the end, or of another record is the caller's error; the record goes on.
    assert_eq!(core.load_record(kind, 0, length, 0, first), Err(Status::InvalidArgument));
    let past = vec![0; rest.len() + ONE];
    assert_eq!(
        core.load_record(kind, 0, length, u64::try_from(LOAD_PART).unwrap(), &past),
        Err(Status::InvalidArgument)
    );
    assert_eq!(load(&mut core, RecordKind::BootCountAndSeed, &seed.bytes, LOAD_PART), Err(Status::InvalidArgument));
    assert_eq!(core.start_session(NOW), Err(Status::WrongState), "a record is given only in part");
    core.load_record(kind, 0, length, u64::try_from(LOAD_PART).unwrap(), rest).unwrap();
    load(&mut core, RecordKind::BootCountAndSeed, &seed.bytes, LOAD_PART).unwrap();
    // The same record again does not agree with the one loaded before it.
    assert_eq!(load(&mut core, RecordKind::DeviceKey, &key.bytes, LOAD_PART), Err(Status::InvalidRecord));
    assert_eq!(core.start_session(NOW), Err(Status::WrongState));
}

#[test]
fn the_seed_record_is_not_taken_once_this_startup_made_its_seed() {
    let (_, seed) = first_startup(ENTROPY_BYTE);
    let config = test_config();
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    core.add_entropy(&entropy(ENTROPY_BYTE)).unwrap();
    assert_eq!(core.generate_device_key(u32::from(first_suite().value())), Err(Status::SeedNotStored));
    assert_eq!(load(&mut core, RecordKind::BootCountAndSeed, &seed.bytes, LOAD_PART), Err(Status::WrongState));
}

/// The boot counts of the first two sessions of a device.
const FIRST_TWO_BOOT_COUNTS: (u32, u32) = (1, 2);

#[test]
fn a_record_is_not_lent_before_the_earlier_one_of_its_kind_and_index_is_confirmed() {
    for result in [Status::Ok, Status::StorageFailed] {
        let config = test_config();
        let mut memory = Memory::new(&config, FILL_BYTE);
        let mut core = memory.core(config);
        let suite = u32::from(first_suite().value());
        core.add_entropy(&ENTROPY).unwrap();
        assert_eq!(core.generate_device_key(suite), Err(Status::SeedNotStored));
        store_next(&mut core);
        core.generate_device_key(suite).unwrap();
        store_next(&mut core);

        // Two sessions started one after the other queue two records of the boot count: written in
        // the other order, they would leave the smaller boot count in nonvolatile memory.
        core.start_session(NOW).unwrap();
        let first = poll_record(&mut core).unwrap();
        core.start_session(NOW).unwrap();
        assert!(poll_record(&mut core).is_none(), "the first is not confirmed");
        core.confirm_store(first.store_id, result.value(), PLATFORM_CODE).unwrap();
        let second = poll_record(&mut core).unwrap();
        assert_eq!((first.kind, first.index), (second.kind, second.index));
        assert_eq!((boot_count_of(&first), boot_count_of(&second)), FIRST_TWO_BOOT_COUNTS, "{result:?}");
        assert!(poll_record(&mut core).is_none());
    }
}

#[test]
fn a_failed_write_leaves_nothing_that_depended_on_it() {
    let config = test_config();
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    let suite = u32::from(first_suite().value());
    core.add_entropy(&entropy(ENTROPY_BYTE)).unwrap();
    assert_eq!(core.generate_device_key(suite), Err(Status::SeedNotStored));
    let first_seed = poll_record(&mut core).unwrap();
    core.confirm_store(first_seed.store_id, Status::StorageFailed.value(), PLATFORM_CODE).unwrap();
    let failed = core
        .poll_log()
        .unwrap()
        .into_iter()
        .chain(core::iter::from_fn(|| core.poll_log().unwrap()))
        .find(|record| record.status == Status::StorageFailed)
        .unwrap();
    assert_eq!((failed.level, failed.underlying_code), (LogLevel::Warning, PLATFORM_CODE));

    // The seed was not stored: the generator made from it is gone, and the next need makes another.
    assert_eq!(core.generate_device_key(suite), Err(Status::SeedNotStored));
    let second_seed = store_next(&mut core);
    assert_ne!(second_seed.bytes, first_seed.bytes);
    core.generate_device_key(suite).unwrap();
    let first_key = poll_record(&mut core).unwrap();
    assert!(core.areas.device_private.iter().any(|byte| *byte != 0));
    let last_error = core.last_error().copied();
    core.confirm_store(first_key.store_id, Status::StorageFailed.value(), PLATFORM_CODE).unwrap();
    assert!(core.device_public_key().is_none(), "a key not stored is erased");
    let areas =
        [&core.areas.device_candidate, &core.areas.device_private, &core.areas.device_public, &core.areas.record_out];
    assert!(areas.iter().all(|area| area.iter().all(|byte| *byte == 0)), "its bytes are zero, also those lent");
    assert_eq!(core.last_error().copied(), last_error, "a failed write is no failed call");
    core.generate_device_key(suite).unwrap();
    let second_key = store_next(&mut core);
    assert_ne!(second_key.bytes, first_key.bytes);
    assert!(core.areas.record_out.iter().all(|byte| *byte == 0), "a record written is not kept lent");

    core.start_session(NOW).unwrap();
    let session = poll_record(&mut core).unwrap();
    assert_eq!(boot_count_of(&session), 1);
    core.confirm_store(session.store_id, Status::StorageFailed.value(), PLATFORM_CODE).unwrap();
    core.start_session(NOW).unwrap();
    assert_eq!(boot_count_of(&store_next(&mut core)), 1, "nothing was sent under the count that was not written");
}

/// The record of the second seed of a new device and that of its device key. The device is given `later` while its
/// first seed waits, and the write of that seed fails.
fn second_seed_and_key(later: &[u8]) -> (Polled, Polled) {
    let config = test_config();
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    let suite = u32::from(first_suite().value());
    core.add_entropy(&entropy(ENTROPY_BYTE)).unwrap();
    assert_eq!(core.generate_device_key(suite), Err(Status::SeedNotStored));
    let first = poll_record(&mut core).unwrap();
    core.add_entropy(later).unwrap();
    core.confirm_store(first.store_id, Status::StorageFailed.value(), PLATFORM_CODE).unwrap();
    assert_eq!(core.generate_device_key(suite), Err(Status::SeedNotStored));
    let second = store_next(&mut core);
    core.generate_device_key(suite).unwrap();
    (second, store_next(&mut core))
}

#[test]
fn bytes_given_while_a_seed_waits_are_in_the_next_seed_when_its_write_fails() {
    let (without, key_without) = second_seed_and_key(&[]);
    // Fewer bytes than a seed is made from, as many, and more.
    for length in [ONE, MIN_ENTROPY_LENGTH, MIN_ENTROPY_LENGTH + ONE] {
        let [first, other] = [ENTROPY_BYTE, OTHER_ENTROPY_BYTE].map(|byte| second_seed_and_key(&vec![byte; length]));
        for (seed, key) in [&first, &other] {
            assert_ne!(seed.bytes, without.bytes, "{length} bytes");
            assert_ne!(key.bytes, key_without.bytes, "{length} bytes");
        }
        assert_ne!(first.0.bytes, other.0.bytes, "{length} bytes");
        assert_ne!(first.1.bytes, other.1.bytes, "{length} bytes");
    }
}

#[test]
fn confirmations_name_a_record_polled_whole() {
    let config = test_config();
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    core.add_entropy(&entropy(ENTROPY_BYTE)).unwrap();
    assert_eq!(core.generate_device_key(u32::from(first_suite().value())), Err(Status::SeedNotStored));
    let first_part = core.poll_store().unwrap().unwrap();
    let store_id = first_part.store_id;
    assert!(first_part.part.len() < BOOT_COUNT_AND_SEED_LENGTH);
    assert_eq!(core.confirm_store(store_id, Status::Ok.value(), 0), Err(Status::InvalidArgument), "not polled whole");
    while core.poll_store().unwrap().is_some_and(|part| part.store_id == store_id) {}
    assert_eq!(core.confirm_store(store_id, OTHER_RESULT.value(), 0), Err(Status::InvalidArgument));
    let unknown = store_id.checked_add(u32::try_from(ONE).unwrap()).unwrap();
    assert_eq!(core.confirm_store(unknown, Status::Ok.value(), 0), Err(Status::InvalidArgument));
    core.confirm_store(store_id, Status::Ok.value(), 0).unwrap();
    assert_eq!(core.confirm_store(store_id, Status::Ok.value(), 0), Err(Status::InvalidArgument), "confirmed once");
}

#[test]
fn the_smallest_tables_hold_what_a_step_of_the_core_puts_in_them_together() {
    let least = usize::try_from(MIN_QUEUED_OUTPUTS).unwrap();
    let records =
        [super::state::GENERATION_RECORDS, super::state::EPOCH_RECORDS, super::state::RecordsLeft::ALL.kinds().count()];
    // A smaller table would never have room for them, and one of them fills the smallest.
    assert_eq!(records.into_iter().max(), Some(least));
}

#[test]
fn a_full_table_of_records_refuses_and_changes_nothing() {
    let limits = Limits { max_queued_outputs: MIN_QUEUED_OUTPUTS, ..test_limits() };
    let config = config_with(limits, KeyLocation::InLibrary);
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    let suite = u32::from(first_suite().value());
    core.add_entropy(&entropy(ENTROPY_BYTE)).unwrap();
    assert_eq!(core.generate_device_key(suite), Err(Status::SeedNotStored));
    let seed = store_next(&mut core);
    core.generate_device_key(suite).unwrap();
    // The key record waits, and records of another kind take the rest of the table.
    let other = |content: &StoreContent| *content == StoreContent::CertificateNumber;
    while StoreQueue::has_room(core.store_table, ONE) {
        core.queue_record(StoreContent::CertificateNumber).unwrap();
    }
    assert_eq!(core.start_session(NOW), Err(Status::Capacity), "the table of records is full");
    StoreQueue::unqueue(core.store_table, other);
    let key = store_next(&mut core);
    core.start_session(NOW).unwrap();
    assert_eq!(boot_count_of(&store_next(&mut core)), 1, "the refused call raised nothing");
    assert_eq!((seed.kind, key.kind), (RecordKind::BootCountAndSeed, RecordKind::DeviceKey));
}

/// An application protocol of the tests.
const TEST_PROTOCOL: u16 = 7;
/// A limit of received packets of the tests.
const TEST_RECEIVE_LIMIT: u32 = 3;
/// A transfer number of the tests.
const TEST_TRANSFER: Number = Number::FIRST;
/// The bytes of entropy an application gives in the tests.
const ENTROPY: [u8; MIN_ENTROPY_LENGTH] = [ENTROPY_BYTE; MIN_ENTROPY_LENGTH];

/// The commands of `commands_of_the_bus`.
const BUS_COMMANDS: usize = 7;

/// What each command a core that goes no further refuses gives on `core`.
fn commands_of_the_bus(core: &mut Core<'_>) -> [Result<(), Status>; BUS_COMMANDS] {
    let reference = vec![0; first_suite().lengths().hash];
    [
        core.set_session_lifetime(crate::codec::MIN_SESSION_LIFETIME),
        core.handle_timeout(NOW),
        core.add_entropy(&ENTROPY),
        core.cancel_transfer(NOW, &reference, TEST_TRANSFER),
        core.set_receive_limit(TEST_PROTOCOL, TEST_RECEIVE_LIMIT),
        core.forget_transfers(&reference, TEST_TRANSFER.get()),
        core.forget_packets(&reference, TEST_TRANSFER, TEST_TRANSFER.get()),
    ]
}

#[test]
fn a_core_that_stopped_or_refused_a_record_refuses_the_commands_of_the_bus() {
    let (key, seed) = first_startup(ENTROPY_BYTE);
    // Stopped: the session with the largest boot count has ended.
    let mut last = seed.bytes.clone();
    last[BOOT_COUNT_OFFSET..BOOT_COUNT_OFFSET + BOOT_COUNT_LENGTH].copy_from_slice(&u32::MAX.to_be_bytes());
    let config = test_config();
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    load(&mut core, RecordKind::DeviceKey, &key.bytes, LOAD_PART).unwrap();
    load(&mut core, RecordKind::BootCountAndSeed, &last, LOAD_PART).unwrap();
    assert_eq!(core.start_session(NOW), Err(Status::Stopped));
    for result in commands_of_the_bus(&mut core) {
        assert_eq!(result, Err(Status::Stopped));
    }
    // A record refused: the core goes no further.
    let config = test_config();
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    assert_eq!(
        load(&mut core, RecordKind::DeviceKey, &key.bytes[..key.bytes.len() - ONE], LOAD_PART),
        Err(Status::InvalidRecord)
    );
    for result in commands_of_the_bus(&mut core) {
        assert_eq!(result, Err(Status::WrongState));
    }
}

#[test]
fn a_group_member_announces_the_session_with_the_largest_boot_count_and_stops_after_it() {
    let config = managing_config();
    let mut memories = memories(&config, DEVICES);
    let (mut nodes, mut storages, group) = managed_group(&mut memories, config);
    let storage = &mut storages[FIRST];
    member_starts(&mut nodes[FIRST], storage, &group, LineIndex::FIRST);
    let mut bytes = storage.bytes_of(RecordKind::BootCountAndSeed, 0);
    let field = BOOT_COUNT_OFFSET..BOOT_COUNT_OFFSET + BOOT_COUNT_LENGTH;
    bytes[field].copy_from_slice(&(u32::MAX - 1).to_be_bytes());
    storage.put(RecordKind::BootCountAndSeed, 0, bytes);
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    storage.load_into(&mut core);
    core.start_session(NOW).unwrap();
    assert!(poll_message(&mut core).is_none(), "its boot count is not written");
    assert_eq!(boot_count_of(&store_next(&mut core)), u32::MAX);
    let message = poll_message(&mut core).unwrap();
    let AnyMessage::AnnouncementWithLine(announced) = AnyMessage::decode(&message.bytes, first_suite()).unwrap() else {
        panic!("the announcement of a group member")
    };
    let announced = announced.announcement;
    assert_eq!((announced.device(), announced.boot_count()), (core.state().device.as_bytes(), Number::LAST));
    assert_eq!(core.start_session(NOW), Err(Status::Stopped));
    assert_eq!((core.state().role, core.state().stop_reason), (Role::Stopped, StopReason::BootCountExhausted));
    assert!(poll_message(&mut core).is_none() && poll_record(&mut core).is_none());
}

#[test]
fn a_refused_argument_names_the_section_that_states_its_rule() {
    const INTERFACE: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/spec/api.md"));
    let section = SECTION_ARGUMENTS.to_str().unwrap().strip_prefix("api ").unwrap();
    let (_, text) = INTERFACE.split_once(&format!("\n### {section}. ")).unwrap();
    let text = text.split("\n### ").next().unwrap();
    assert!(text.contains("An argument is out of its range, a pointer that must not be NULL is NULL"), "{text}");
}

#[test]
fn at_the_largest_boot_count_the_device_stops() {
    let (key, seed) = first_startup(ENTROPY_BYTE);
    let with_boot_count = |boot_count: u32| {
        let mut bytes = seed.bytes.clone();
        bytes[BOOT_COUNT_OFFSET..BOOT_COUNT_OFFSET + BOOT_COUNT_LENGTH].copy_from_slice(&boot_count.to_be_bytes());
        bytes
    };
    let config = test_config();
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    load(&mut core, RecordKind::DeviceKey, &key.bytes, LOAD_PART).unwrap();
    load(&mut core, RecordKind::BootCountAndSeed, &with_boot_count(u32::MAX - 1), LOAD_PART).unwrap();
    core.start_session(NOW).unwrap();
    assert_eq!(boot_count_of(&store_next(&mut core)), u32::MAX, "a session with the largest count begins");
    assert_eq!(core.start_session(NOW), Err(Status::Stopped));
    assert_eq!(core.poll_event().unwrap(), Some((Event::Stopped { reason: StopReason::BootCountExhausted }, 1)));
    let state = core.state();
    assert_eq!(
        (state.role, state.stop_reason, state.state_version),
        (Role::Stopped, StopReason::BootCountExhausted, 1)
    );
    assert_eq!(core.start_session(NOW), Err(Status::Stopped));
    assert!(poll_record(&mut core).is_none());
    assert_eq!(core.poll_event().unwrap(), None, "stopped once");

    let config = test_config();
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    load(&mut core, RecordKind::DeviceKey, &key.bytes, LOAD_PART).unwrap();
    load(&mut core, RecordKind::BootCountAndSeed, &with_boot_count(u32::MAX), LOAD_PART).unwrap();
    assert_eq!(core.start_session(NOW), Err(Status::Stopped), "a restart after that session stops too");
    assert!(poll_record(&mut core).is_none());
}

/// The record of the first random seed of a new device, which holds no device key yet: the one a device
/// is made with, or the one it wrote before it lost power and wrote no device key.
fn first_seed_record() -> Polled {
    let config = test_config();
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    core.add_entropy(&ENTROPY).unwrap();
    assert_eq!(core.generate_device_key(u32::from(first_suite().value())), Err(Status::SeedNotStored));
    store_next(&mut core)
}

/// The number of the group state in the record of a removal of the tests.
const REMOVING_STATE: Number = Number::of(2);

#[test]
fn a_device_given_the_record_of_its_seed_alone_makes_its_key_with_that_seed() {
    let seed = first_seed_record();
    for location in [KeyLocation::InLibrary, KeyLocation::External] {
        let config = config_with(test_limits(), location);
        let mut memory = Memory::new(&config, FILL_BYTE);
        let mut core = memory.core(config);
        let suite = first_suite();
        let number = u32::from(suite.value());
        load(&mut core, RecordKind::BootCountAndSeed, &seed.bytes, LOAD_PART).unwrap();
        // No random bytes are added: the seed given back is enough. The first call takes the records given
        // back, as a start does, and none comes after it.
        if location == KeyLocation::InLibrary {
            assert_eq!(core.generate_device_key(number), Err(Status::SeedNotStored));
            let late = load(&mut core, RecordKind::BootCountAndSeed, &seed.bytes, LOAD_PART);
            assert_eq!(late, Err(Status::WrongState));
            let next_seed = store_next(&mut core);
            assert_eq!((next_seed.kind, boot_count_of(&next_seed)), (RecordKind::BootCountAndSeed, 0));
            assert_ne!(next_seed.bytes, seed.bytes);
            assert_eq!(core.generate_device_key(number), Ok(()));
        } else {
            let public = vec![ENTROPY_BYTE; suite.lengths().device_key];
            assert_eq!(core.set_external_device_key(number, &public), Ok(()));
        }
        let key = store_next(&mut core);
        assert_eq!(key.kind, RecordKind::DeviceKey);
        assert_eq!(load(&mut core, RecordKind::DeviceKey, &key.bytes, LOAD_PART), Err(Status::WrongState));
        core.start_session(NOW).unwrap();
        let session = store_next(&mut core);
        assert_eq!((session.kind, boot_count_of(&session)), (RecordKind::BootCountAndSeed, 1), "{location:?}");
    }
}

#[test]
fn a_device_that_made_or_was_named_its_key_is_given_no_record() {
    for location in [KeyLocation::InLibrary, KeyLocation::External] {
        let config = config_with(test_limits(), location);
        let mut memory = Memory::new(&config, FILL_BYTE);
        let mut core = memory.core(config);
        let number = u32::from(first_suite().value());
        if location == KeyLocation::InLibrary {
            core.add_entropy(&ENTROPY).unwrap();
            assert_eq!(core.generate_device_key(number), Err(Status::SeedNotStored));
            store_next(&mut core);
            core.generate_device_key(number).unwrap();
        } else {
            let public = vec![ENTROPY_BYTE; first_suite().lengths().device_key];
            core.set_external_device_key(number, &public).unwrap();
        }
        let removed = removal_record(None, REMOVING_STATE);
        let state = core.state();
        for (kind, record) in
            [(RecordKind::Removed, &removed), (RecordKind::BootCountAndSeed, &first_seed_record().bytes)]
        {
            assert_eq!(load(&mut core, kind, record, LOAD_PART), Err(Status::WrongState), "{location:?}, {kind:?}");
        }
        assert_eq!(core.state(), state);
        // The device goes on as a new one.
        assert_eq!(store_next(&mut core).kind, RecordKind::DeviceKey);
    }
}

#[test]
fn a_device_given_other_records_and_no_device_key_makes_no_key() {
    let seed = first_seed_record();
    let removed = removal_record(None, REMOVING_STATE);
    for location in [KeyLocation::InLibrary, KeyLocation::External] {
        let config = config_with(test_limits(), location);
        let mut memory = Memory::new(&config, FILL_BYTE);
        let mut core = memory.core(config);
        let suite = first_suite();
        let number = u32::from(suite.value());
        let public = vec![ENTROPY_BYTE; suite.lengths().device_key];
        load(&mut core, RecordKind::BootCountAndSeed, &seed.bytes, LOAD_PART).unwrap();
        load(&mut core, RecordKind::Removed, &removed, LOAD_PART).unwrap();
        // Without the record of its device key a device wrote the record of its seed alone: the set is
        // refused, and the core goes no further.
        let make = |core: &mut Core<'_>| match location {
            KeyLocation::InLibrary => core.generate_device_key(number),
            KeyLocation::External => core.set_external_device_key(number, &public),
        };
        assert_eq!(make(&mut core), Err(Status::InvalidRecord), "{location:?}");
        assert_eq!(make(&mut core), Err(Status::WrongState));
        assert_eq!(load(&mut core, RecordKind::DeviceKey, &seed.bytes, LOAD_PART), Err(Status::WrongState));
        assert_eq!(core.poll_store().map(|part| part.is_some()), Err(Status::WrongState));
    }
}

#[test]
fn a_key_held_outside_is_named_once_and_kept_as_a_public_record() {
    let config = config_with(test_limits(), KeyLocation::External);
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    let suite = first_suite();
    let value = u32::from(suite.value());
    let public = vec![ENTROPY_BYTE; suite.lengths().device_key];
    assert_eq!(core.generate_device_key(value), Err(Status::WrongState));
    assert_eq!(core.set_external_device_key(value, &public[ONE..]), Err(Status::InvalidArgument));
    assert_eq!(core.set_external_device_key(u32::from(u16::MAX), &public), Err(Status::UnsupportedCipherSuite));
    core.set_external_device_key(value, &public).unwrap();
    assert_eq!(core.set_external_device_key(value, &public), Err(Status::WrongState));
    let record = store_next(&mut core);
    assert_eq!((record.kind, record.secret), (RecordKind::DeviceKey, false));
    assert_eq!(core.start_session(NOW), Err(Status::NeedsEntropy), "no seed, no bytes");

    let config = config_with(test_limits(), KeyLocation::External);
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    load(&mut core, RecordKind::DeviceKey, &record.bytes, LOAD_PART).unwrap();
    assert_eq!(core.device_public_key().unwrap(), public.as_slice());
}

#[test]
fn every_failure_is_a_log_record_and_the_last_error() {
    let limits = Limits { max_log_records: u32::try_from(ONE + ONE).unwrap(), ..test_limits() };
    let config = config_with(limits, KeyLocation::InLibrary);
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    core.set_diagnostics_mode(DiagnosticsMode::Release.value()).unwrap();
    assert_eq!(core.last_error(), None);
    assert_eq!(core.set_diagnostics_mode(UNKNOWN_MODE), Err(Status::InvalidArgument));
    assert_eq!(core.start_session(NOW), Err(Status::WrongState));
    assert_eq!(core.generate_device_key(u32::from(u16::MAX)), Err(Status::UnsupportedCipherSuite));
    let last = *core.last_error().unwrap();
    assert_eq!((last.status, last.section, last.time), (Status::UnsupportedCipherSuite, c"format 4.11", NOW));
    // The place is the name of the file and the line, without the folders of the system that builds it.
    let place = last.source_location.to_str().unwrap();
    let (file, line) = place.split_once(':').unwrap();
    assert_eq!(file, "mod.rs", "{place}");
    assert!(line.parse::<u32>().is_ok_and(|line| line > 0), "{place}");
    // Three failures, two places: the oldest is dropped and the next record says so.
    let second = core.poll_log().unwrap().unwrap();
    assert_eq!((second.status, second.dropped_before), (Status::WrongState, 1));
    assert_eq!(core.poll_log().unwrap().unwrap(), LogRecord { dropped_before: 0, ..last });
    assert_eq!(core.poll_log().unwrap(), None);
    let mut text = String::new();
    last.describe(&mut text).unwrap();
    assert_eq!(text, "This cipher suite is not supported.");

    // Debug mode: steps too, and the cause under the message.
    core.set_diagnostics_mode(DiagnosticsMode::Debug.value()).unwrap();
    core.add_entropy(&entropy(ENTROPY_BYTE)).unwrap();
    let step = core.poll_log().unwrap().unwrap();
    assert_eq!((step.level, step.status, step.diagnostics), (LogLevel::Debug, Status::Ok, DiagnosticsMode::Debug));
    assert_eq!(core.generate_device_key(u32::from(u16::MAX)), Err(Status::UnsupportedCipherSuite));
    let mut text = String::new();
    core.last_error().unwrap().describe(&mut text).unwrap();
    assert!(text.starts_with("This cipher suite is not supported.\nCPB_STATUS_UNSUPPORTED_CIPHER_SUITE (7), check CPB_CHECK_NONE (0), format 4.11"), "{text}");
}

#[test]
fn the_wipe_leaves_only_zeros_and_every_later_call_is_refused() {
    let config = test_config();
    let mut memory = Memory::new(&config, FILL_BYTE);
    {
        let mut core = memory.core(config);
        core.add_entropy(&entropy(ENTROPY_BYTE)).unwrap();
        let suite = u32::from(first_suite().value());
        assert_eq!(core.generate_device_key(suite), Err(Status::SeedNotStored));
        store_next(&mut core);
        core.generate_device_key(suite).unwrap();
        let _ = core.poll_store().unwrap();
        assert!(!core.random.holds_nothing());
        core.wipe().unwrap();
        assert!(matches!(core.phase, super::Phase::Wiped));
        assert!(core.random.holds_nothing(), "the wipe erases the generators and the waiting bytes");
        assert_eq!(core.wipe(), Err(Status::WrongState));
        assert_eq!(core.add_entropy(&[ENTROPY_BYTE]), Err(Status::WrongState));
        assert_eq!(core.start_session(NOW), Err(Status::WrongState));
        assert_eq!(core.poll_store(), Err(Status::WrongState));
        assert_eq!(core.poll_log(), Err(Status::WrongState));
        assert_eq!(core.poll_event(), Err(Status::WrongState));
        assert_eq!(core.confirm_store(1, Status::Ok.value(), 0), Err(Status::WrongState));
        assert_eq!(core.load_record(RecordKind::DeviceKey.value(), 0, 1, 0, &[0]), Err(Status::WrongState));
        assert!(core.device_public_key().is_none() && core.last_error().is_none());
    }
    assert!(memory.bytes.iter().all(|byte| *byte == 0), "every area is zero");
    assert!(memory.store.iter().all(|slot| *slot == StoreSlot::default()));
    assert!(memory.log.iter().all(|record| *record == LogRecord::default()));
}

#[test]
fn the_wipe_forgets_what_the_core_noted_of_its_records_and_of_a_message() {
    let seed = first_seed_record();
    let config = config_with(test_limits(), KeyLocation::External);
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    let suite = first_suite();
    // A record is given back and taken as the device names its key.
    load(&mut core, RecordKind::BootCountAndSeed, &seed.bytes, LOAD_PART).unwrap();
    let public = vec![ENTROPY_BYTE; suite.lengths().device_key];
    core.set_external_device_key(u32::from(suite.value()), &public).unwrap();
    assert_ne!((core.records_given, core.group_taken), (GivenRecords::None, TakenGroup::NOT_YET));
    // The check an owner key update failed in a message that came in parts, kept until that message ends.
    core.failed_link = Some(Rule::Signature);
    core.wipe().unwrap();
    assert_eq!((core.records_given, core.group_taken), (GivenRecords::None, TakenGroup::NOT_YET));
    assert_eq!(core.failed_link, None);
}

#[test]
fn a_table_of_another_size_is_refused() {
    let config = test_config();
    let mut memory = Memory::new(&config, FILL_BYTE);
    let short = memory.bytes.len() - ONE;
    let tables = Tables {
        store: &mut memory.store,
        events: &mut memory.events,
        log: &mut memory.log,
        peers: &mut memory.peers,
        addresses: &mut memory.addresses,
        copied: &mut memory.copied,
        taken_sessions: &mut memory.taken_sessions,
        transfers: &mut memory.transfers,
        queue: &mut memory.queue,
        codes: &mut memory.codes,
        exchanges: &mut memory.exchanges,
        requests: &mut memory.requests,
        bytes: &mut memory.bytes[..short],
    };
    assert_eq!(Core::new(config, tables).unwrap_err().status, Status::MemoryTooSmall);
    let mut longer = vec![0; short + ONE + ONE];
    let tables = Tables {
        store: &mut memory.store,
        events: &mut memory.events,
        log: &mut memory.log,
        peers: &mut memory.peers,
        addresses: &mut memory.addresses,
        copied: &mut memory.copied,
        taken_sessions: &mut memory.taken_sessions,
        transfers: &mut memory.transfers,
        queue: &mut memory.queue,
        codes: &mut memory.codes,
        exchanges: &mut memory.exchanges,
        requests: &mut memory.requests,
        bytes: &mut longer,
    };
    assert_eq!(Core::new(config, tables).unwrap_err().status, Status::InvalidArgument);
    // A table of peers of another length is refused as the bytes are.
    let mut no_peers = Vec::new();
    let tables = Tables {
        store: &mut memory.store,
        events: &mut memory.events,
        log: &mut memory.log,
        peers: &mut no_peers,
        addresses: &mut memory.addresses,
        copied: &mut memory.copied,
        taken_sessions: &mut memory.taken_sessions,
        transfers: &mut memory.transfers,
        queue: &mut memory.queue,
        codes: &mut memory.codes,
        exchanges: &mut memory.exchanges,
        requests: &mut memory.requests,
        bytes: &mut memory.bytes,
    };
    assert_eq!(Core::new(config, tables).unwrap_err().status, Status::MemoryTooSmall);
    let _: (Config, CipherSuite) = (config, first_suite());
}

#[test]
fn a_record_of_a_kind_this_library_does_not_name_is_too_new() {
    let (key, _) = first_startup(ENTROPY_BYTE);
    let config = test_config();
    let mut memory = Memory::new(&config, FILL_BYTE);
    let mut core = memory.core(config);
    let length = u64::try_from(key.bytes.len()).unwrap();
    assert_eq!(core.load_record(UNKNOWN_KIND, 0, length, 0, &key.bytes), Err(Status::RecordTooNew));
    let record = core.poll_log().unwrap().unwrap();
    assert_eq!(record.status, Status::RecordTooNew);
    // Written by a later library: this one goes no further (`api.md` 5.2).
    assert_eq!(load(&mut core, RecordKind::DeviceKey, &key.bytes, LOAD_PART), Err(Status::WrongState));
    assert_eq!(core.start_session(NOW), Err(Status::WrongState));
}

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the forms of the records (`api.md` 5.2): each form written and read back byte
//! for byte, and every way a record given back can be wrong refused with its status: cut at any
//! length, a byte after its end, a later or unknown form, another kind, a field out of range.

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::config::{Config, device_candidate_length};
use super::names::{KeyLocation, RecordKind};
use super::records::*;
use super::unit_support::{KIND_LENGTH, built_suites, config_with, first_suite, test_config, test_limits};
use crate::codec::{CipherSuite, Number};
use crate::crypto::drbg::{HmacDrbg, OUTPUT_LENGTH, RESEED_INTERVAL};
use crate::status::Status;

/// A byte of the candidate of the samples.
const CANDIDATE_BYTE: u8 = 0x11;
/// A byte of the public key of the samples.
const PUBLIC_BYTE: u8 = 0x22;
/// A byte of `V` of the samples.
const VALUE_BYTE: u8 = 0x33;
/// A byte of `Key` of the samples.
const KEY_BYTE: u8 = 0x44;
/// A boot count of the samples.
const SAMPLE_BOOT_COUNT: Number = Number::of(0x0102_0304);
/// A reseed counter of the samples.
const SAMPLE_RESEED_COUNTER: u64 = 7;
/// A location byte that names no location.
const UNKNOWN_LOCATION: u8 = 2;
/// A suite value that names no suite.
const UNREGISTERED_SUITE: u16 = 0x00FF;
/// The offset of `cipher_suite` in the device key record.
const SUITE_OFFSET: usize = RECORD_HEADER_LENGTH;
/// Bytes of `cipher_suite`.
const SUITE_LENGTH: usize = 2;
/// Bytes of `reseed_counter`.
const RESEED_COUNTER_LENGTH: usize = 8;
/// The offset of `location` in the device key record.
const LOCATION_OFFSET: usize = SUITE_OFFSET + SUITE_LENGTH;
/// The offset of `reseed_counter` in the record of the boot count and the random seed.
const RESEED_COUNTER_OFFSET: usize = BOOT_COUNT_AND_SEED_LENGTH - RESEED_COUNTER_LENGTH;
/// The first form of every record, and the least reseed counter.
const FIRST: u16 = 1;
/// One byte, by which the samples are made shorter or a value larger.
const ONE: usize = 1;
/// The reseed counter after the last request a generator serves, and the one after it.
const LAST_RESEED_COUNTER: u64 = RESEED_INTERVAL + 1;
/// A reseed counter that no generator has.
const PAST_RESEED_COUNTER: u64 = LAST_RESEED_COUNTER + 1;

/// The device key record of `suite` at `location`, written.
fn device_key_bytes(suite: CipherSuite, location: KeyLocation) -> Vec<u8> {
    let candidate = match location {
        KeyLocation::InLibrary => vec![CANDIDATE_BYTE; device_candidate_length(suite)],
        KeyLocation::External => Vec::new(),
    };
    let public_key = vec![PUBLIC_BYTE; suite.lengths().device_key];
    let record = DeviceKeyRecord { suite, location, candidate: &candidate, public_key: &public_key };
    let mut out = vec![0; device_key_length(suite, location)];
    let length = encode_device_key(&record, &mut out).unwrap();
    assert_eq!(length, out.len());
    out
}

/// A sample of the record of the boot count and the random seed, written.
fn seed_bytes() -> Vec<u8> {
    let drbg = HmacDrbg::from_state([VALUE_BYTE; OUTPUT_LENGTH], [KEY_BYTE; OUTPUT_LENGTH], SAMPLE_RESEED_COUNTER);
    let mut out = vec![0; BOOT_COUNT_AND_SEED_LENGTH];
    assert_eq!(encode_boot_count_and_seed(Some(SAMPLE_BOOT_COUNT), &drbg, &mut out), Ok(BOOT_COUNT_AND_SEED_LENGTH));
    out
}

/// The configuration of a test with the key at `location`.
fn config_at(location: KeyLocation) -> Config {
    config_with(test_limits(), location)
}

#[test]
fn the_device_key_record_is_written_field_by_field_and_read_back() {
    for suite in built_suites() {
        for location in KeyLocation::ALL {
            let bytes = device_key_bytes(suite, location);
            let mut expected = u16::try_from(RecordKind::DeviceKey.value()).unwrap().to_be_bytes().to_vec();
            expected.extend_from_slice(&DEVICE_KEY_FORM.to_be_bytes());
            expected.extend_from_slice(&suite.value().to_be_bytes());
            expected.push(match location {
                KeyLocation::InLibrary => LOCATION_IN_LIBRARY,
                KeyLocation::External => LOCATION_EXTERNAL,
            });
            if location == KeyLocation::InLibrary {
                expected.extend(core::iter::repeat_n(CANDIDATE_BYTE, device_candidate_length(suite)));
            }
            expected.extend(core::iter::repeat_n(PUBLIC_BYTE, suite.lengths().device_key));
            assert_eq!(bytes, expected, "{suite:?} {location:?}");
            assert_eq!(RecordHeader::read(&bytes).unwrap().check(RecordKind::DeviceKey), Ok(DEVICE_KEY_FORM));
            let read = decode_device_key(&bytes, &config_at(location)).unwrap();
            assert_eq!((read.suite, read.location), (suite, location));
            assert!(read.candidate.iter().all(|byte| *byte == CANDIDATE_BYTE));
            assert_eq!(read.public_key, vec![PUBLIC_BYTE; suite.lengths().device_key]);
        }
    }
}

#[test]
fn a_device_key_record_cut_or_with_a_byte_more_is_invalid() {
    let suite = first_suite();
    let config = test_config();
    let bytes = device_key_bytes(suite, KeyLocation::InLibrary);
    for length in 0..bytes.len() {
        let refused = decode_device_key(&bytes[..length], &config).unwrap_err();
        assert_eq!(refused.status, Status::InvalidRecord, "{length}");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(decode_device_key(&longer, &config), Err(RecordRefusal { status: Status::InvalidRecord, field: "end" }));
}

#[test]
fn a_device_key_record_with_a_field_out_of_range_is_refused() {
    let suite = first_suite();
    let bytes = device_key_bytes(suite, KeyLocation::InLibrary);
    let config = test_config();

    let mut unregistered = bytes.clone();
    unregistered[SUITE_OFFSET..LOCATION_OFFSET].copy_from_slice(&UNREGISTERED_SUITE.to_be_bytes());
    let refused = decode_device_key(&unregistered, &config).unwrap_err();
    assert_eq!(refused, RecordRefusal { status: Status::InvalidRecord, field: "cipher_suite" });

    let mut location = bytes.clone();
    location[LOCATION_OFFSET] = UNKNOWN_LOCATION;
    assert_eq!(decode_device_key(&location, &config).unwrap_err().field, "location");

    // A key held in the core does not agree with a configuration that keeps it outside.
    let refused = decode_device_key(&bytes, &config_at(KeyLocation::External)).unwrap_err();
    assert_eq!(refused, RecordRefusal { status: Status::InvalidRecord, field: "location" });
}

#[test]
fn a_device_key_record_of_a_suite_not_configured_is_unsupported() {
    let suites = built_suites();
    let (first, rest) = suites.split_first().unwrap();
    if rest.is_empty() {
        return;
    }
    let only_others = Config::new(rest, test_limits(), KeyLocation::InLibrary, 0).unwrap();
    let refused = decode_device_key(&device_key_bytes(*first, KeyLocation::InLibrary), &only_others).unwrap_err();
    assert_eq!(refused, RecordRefusal { status: Status::UnsupportedCipherSuite, field: "cipher_suite" });
}

#[test]
fn the_seed_record_is_written_field_by_field_and_read_back() {
    let bytes = seed_bytes();
    let mut expected = u16::try_from(RecordKind::BootCountAndSeed.value()).unwrap().to_be_bytes().to_vec();
    expected.extend_from_slice(&BOOT_COUNT_AND_SEED_FORM.to_be_bytes());
    expected.extend_from_slice(&SAMPLE_BOOT_COUNT.get().to_be_bytes());
    expected.extend_from_slice(&[VALUE_BYTE; OUTPUT_LENGTH]);
    expected.extend_from_slice(&[KEY_BYTE; OUTPUT_LENGTH]);
    expected.extend_from_slice(&SAMPLE_RESEED_COUNTER.to_be_bytes());
    assert_eq!(bytes, expected);
    let (boot_count, drbg) = decode_boot_count_and_seed(&bytes).unwrap();
    assert_eq!(boot_count, Some(SAMPLE_BOOT_COUNT));
    assert_eq!(drbg.state(), (&[VALUE_BYTE; OUTPUT_LENGTH], &[KEY_BYTE; OUTPUT_LENGTH], SAMPLE_RESEED_COUNTER));
}

#[test]
fn a_seed_record_cut_or_with_a_byte_more_is_invalid() {
    let bytes = seed_bytes();
    for length in 0..bytes.len() {
        assert_eq!(decode_boot_count_and_seed(&bytes[..length]).unwrap_err().status, Status::InvalidRecord);
    }
    let mut longer = bytes;
    longer.push(0);
    assert_eq!(
        decode_boot_count_and_seed(&longer).unwrap_err(),
        RecordRefusal { status: Status::InvalidRecord, field: "end" }
    );
}

#[test]
fn a_seed_record_takes_only_reseed_counters_a_generator_has() {
    let with_counter = |counter: u64| {
        let mut bytes = seed_bytes();
        bytes[RESEED_COUNTER_OFFSET..].copy_from_slice(&counter.to_be_bytes());
        decode_boot_count_and_seed(&bytes).map(|_| ()).map_err(|refusal| refusal.field)
    };
    assert_eq!(with_counter(0), Err("reseed_counter"));
    assert_eq!(with_counter(u64::from(FIRST)), Ok(()));
    assert_eq!(with_counter(LAST_RESEED_COUNTER), Ok(()));
    assert_eq!(with_counter(PAST_RESEED_COUNTER), Err("reseed_counter"));
    assert_eq!(with_counter(u64::MAX), Err("reseed_counter"));
}

#[test]
fn a_header_of_another_kind_or_an_unknown_form_is_refused() {
    let header = |kind: RecordKind, form: u16| RecordHeader { kind: u16::try_from(kind.value()).unwrap(), form };
    let device = RecordKind::DeviceKey;
    let seed = RecordKind::BootCountAndSeed;
    assert_eq!(header(device, DEVICE_KEY_FORM).check(device), Ok(DEVICE_KEY_FORM));
    assert_eq!(header(seed, BOOT_COUNT_AND_SEED_FORM).check(seed), Ok(BOOT_COUNT_AND_SEED_FORM));
    assert_eq!(header(device, DEVICE_KEY_FORM).check(seed).unwrap_err().status, Status::InvalidRecord);
    assert_eq!(
        header(device, 0).check(device).unwrap_err(),
        RecordRefusal { status: Status::InvalidRecord, field: "form" }
    );
    let later = DEVICE_KEY_FORM.checked_add(FIRST).unwrap();
    assert_eq!(
        header(device, later).check(device).unwrap_err(),
        RecordRefusal { status: Status::RecordTooNew, field: "form" }
    );
    assert_eq!(header(device, u16::MAX).check(device).unwrap_err().status, Status::RecordTooNew);
    // A kind of which this library writes no record is not one the core asked to store.
    for kind in RecordKind::ALL.into_iter().filter(|kind| current_form(*kind).is_none()) {
        assert_eq!(header(kind, FIRST).check(kind).unwrap_err().status, Status::InvalidRecord, "{kind:?}");
    }
    assert_eq!(RecordHeader::read(&[0; KIND_LENGTH]), None);
}

#[test]
fn the_largest_record_of_a_suite_bounds_both_forms() {
    for suite in built_suites() {
        let largest = largest_record(suite);
        assert!(largest >= BOOT_COUNT_AND_SEED_LENGTH);
        assert!(largest >= device_key_length(suite, KeyLocation::InLibrary));
        assert!(device_key_length(suite, KeyLocation::External) < device_key_length(suite, KeyLocation::InLibrary));
    }
}

#[test]
fn a_record_too_short_for_its_fields_is_never_written() {
    let suite = first_suite();
    let public_key = vec![PUBLIC_BYTE; suite.lengths().device_key];
    let record = DeviceKeyRecord { suite, location: KeyLocation::External, candidate: &[], public_key: &public_key };
    let mut short = vec![0; device_key_length(suite, KeyLocation::External).checked_sub(ONE).unwrap()];
    assert_eq!(encode_device_key(&record, &mut short), Err(Status::Internal));
    let wrong_key = DeviceKeyRecord { public_key: &public_key[ONE..], ..record };
    assert_eq!(
        encode_device_key(&wrong_key, &mut vec![0; device_key_length(suite, KeyLocation::External)]),
        Err(Status::Internal)
    );
    let drbg = HmacDrbg::from_state([0; OUTPUT_LENGTH], [0; OUTPUT_LENGTH], u64::from(FIRST));
    assert_eq!(
        encode_boot_count_and_seed(None, &drbg, &mut [0; BOOT_COUNT_AND_SEED_LENGTH - ONE]),
        Err(Status::Internal)
    );
}

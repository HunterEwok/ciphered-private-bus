// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The digits of a short bootstrapping code, the counts of its failed attempts, and the records of both
//! (format 8.6; `api.md` 5.2, A.3).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005"
))]

use core::num::NonZeroU32;

use super::names::RecordKind;
use super::records::RecordRefusal;
use super::short_code_records::*;
use super::unit_bootstrap_support::{Disk, NEW, bootstrap_config, host_and_new_of};
use super::unit_pipes_support::memories;
use super::unit_session_support::SESSION_LOAD_PART;
use super::unit_short_code_support::*;
use super::unit_support::{Memory, entropy, load, load_at};
use crate::codec::{
    CipherSuite, MAX_PBKDF_ITERATIONS, MAX_SHORT_CODE_FAILURES, MAX_SHORT_CODE_FAILURES_IN_A_ROW, MIN_PBKDF_ITERATIONS,
    SESPAKE_PBKDF_ITERATIONS,
};
use crate::status::Status;

/// The digits of a code of SPAKE2+.
const EIGHT: usize = 8;
/// The digits of a code of SESPAKE.
const ELEVEN: usize = 11;
/// A device that runs again after another one.
const PAIR: usize = 2;
/// The byte of the values of the tests.
const FILL: u8 = 0x5A;
/// Where the form is in a record.
const FORM_AT: usize = 3;
/// The bytes of a scalar of the suites with SPAKE2+.
const W0_LENGTH: usize = 32;
/// Where the cipher suite is in a record.
const SUITE_AT: usize = 5;

#[test]
fn a_number_is_a_code_unless_its_digits_repeat_or_run() {
    let digits = |number, count| ShortCodeDigits::of_number(number, count).map(|code| code.as_bytes().to_vec());
    assert_eq!(digits(1, EIGHT), Some(b"00000001".to_vec()));
    assert_eq!(digits(99_999_998, EIGHT), Some(b"99999998".to_vec()));
    assert_eq!(digits(40_718_293_650, ELEVEN), Some(b"40718293650".to_vec()));
    let refused = [
        (0, EIGHT),
        (99_999_999, EIGHT),
        (100_000_000, EIGHT),
        (100_000_001, EIGHT),
        (12_345_678, EIGHT),
        (87_654_321, EIGHT),
        (0, ELEVEN),
        (99_999_999_999, ELEVEN),
        (12_345_678_901, ELEVEN),
        (10_987_654_321, ELEVEN),
        (u64::MAX, ELEVEN),
        (1, ELEVEN + 1),
    ];
    for (number, count) in refused {
        assert_eq!(digits(number, count), None, "{number}");
    }
    // Each code of one digit repeated.
    for digit in b'0'..=b'9' {
        for count in [EIGHT, ELEVEN] {
            assert!(ShortCodeDigits::new(&vec![digit; count], count).is_none());
        }
    }
    // The digits that run in one length are allowed in the other only as the format names them.
    assert!(ShortCodeDigits::new(b"01234567", EIGHT).is_some());
    assert!(ShortCodeDigits::new(b"00012345678", ELEVEN).is_some());
    assert_eq!(ShortCodeDigits::numbers(EIGHT), Some(100_000_000));
    assert_eq!(ShortCodeDigits::numbers(ELEVEN), Some(100_000_000_000));
    assert_eq!(format!("{:?}", ShortCodeDigits::new(b"40718293", EIGHT).unwrap()), "ShortCodeDigits");
}

#[test]
fn the_counts_rise_and_fall_as_each_exchange_counts() {
    for suite in short_code_suites() {
        let mut counts = ShortCodeFailures::default();
        for failures in 1..=MAX_SHORT_CODE_FAILURES {
            assert!(!counts.is_at_total_limit());
            counts = counts.raised(suite);
            assert_eq!(counts, all_in_a_row(suite, failures));
            let at_row_limit = counts_in_a_row(suite) && failures >= MAX_SHORT_CODE_FAILURES_IN_A_ROW;
            assert_eq!(counts.is_at_row_limit(), at_row_limit);
            assert_eq!(counts.at_limit(), at_row_limit || failures == MAX_SHORT_CODE_FAILURES);
        }
        assert!(counts.is_at_total_limit());
        let lowered = ShortCodeFailures { failures: MAX_SHORT_CODE_FAILURES - 1, in_a_row: 0 };
        assert_eq!(counts.lowered(), lowered);
        assert!(!lowered.at_limit());
        assert_eq!(ShortCodeFailures::default().lowered(), ShortCodeFailures::default());
        let of_suite = |asked| iterations_of(suite, asked).map(NonZeroU32::get);
        let [least, most] = [MIN_PBKDF_ITERATIONS, MAX_PBKDF_ITERATIONS].map(of_suite);
        if counts_in_a_row(suite) {
            assert_eq!([of_suite(0), least, most], [Some(SESPAKE_PBKDF_ITERATIONS); 3]);
        } else {
            assert_eq!([least, most], [Some(MIN_PBKDF_ITERATIONS), Some(MAX_PBKDF_ITERATIONS)]);
            assert_eq!([0, MIN_PBKDF_ITERATIONS - 1, MAX_PBKDF_ITERATIONS + 1].map(of_suite), [None; 3]);
        }
    }
}

#[test]
fn the_record_of_the_failed_attempts_is_read_as_written_within_the_limits() {
    let written = |failures, in_a_row| {
        let mut out = [0; SHORT_CODE_FAILURES_LENGTH];
        let length = encode_short_code_failures(ShortCodeFailures { failures, in_a_row }, &mut out).unwrap();
        assert_eq!(length, out.len());
        out
    };
    let limit = MAX_SHORT_CODE_FAILURES_IN_A_ROW;
    assert_eq!(written(2, 1), [0, 28, 0, 1, 0, 0, 0, 2, 0, 0, 0, 1]);
    for (failures, in_a_row) in [(0, 0), (1, 1), (limit, limit), (MAX_SHORT_CODE_FAILURES, limit)] {
        let read = decode_short_code_failures(&written(failures, in_a_row));
        assert_eq!(read, Ok(ShortCodeFailures { failures, in_a_row }));
    }
    for (failures, in_a_row, field) in [
        (MAX_SHORT_CODE_FAILURES + 1, 0, "failures"),
        (u32::MAX, u32::MAX, "failures"),
        (MAX_SHORT_CODE_FAILURES, limit + 1, "failures_in_a_row"),
        (1, 2, "failures_in_a_row"),
    ] {
        let read = decode_short_code_failures(&written(failures, in_a_row));
        assert_eq!(read, Err(RecordRefusal::invalid(field)), "{failures} {in_a_row}");
    }
    let whole = written(1, 0);
    for length in 0..whole.len() {
        assert_eq!(decode_short_code_failures(&whole[..length]).unwrap_err().status, Status::InvalidRecord, "{length}");
    }
    let longer = [&whole[..], &[0]].concat();
    assert_eq!(decode_short_code_failures(&longer).unwrap_err().status, Status::InvalidRecord);
    let mut short = [0; SHORT_CODE_FAILURES_LENGTH - 1];
    assert_eq!(encode_short_code_failures(ShortCodeFailures::default(), &mut short), Err(Status::Internal));
}

/// The record of a registration in `suite` with `salt` and `iterations`.
fn registration_record(suite: CipherSuite, salt: &[u8], iterations: u32) -> Vec<u8> {
    let length = short_code_registration_length(suite);
    let others = [super::records::RECORD_HEADER_LENGTH, size_of::<u16>(), salt.len(), size_of::<u32>()];
    let registration = vec![FILL; length.checked_sub(others.iter().sum()).unwrap()];
    let iterations = NonZeroU32::new(iterations).unwrap();
    let mut out = vec![0; length];
    let record = ShortCodeRegistration { suite, salt, iterations, registration: &registration };
    assert_eq!(encode_short_code_registration(&record, &mut out), Ok(length));
    let read = decode_short_code_registration(&out, &bootstrap_config());
    if let Ok(read) = read {
        assert_eq!(read, record);
    }
    out
}

#[test]
fn the_record_of_a_registration_is_read_as_written_with_values_the_suite_allows() {
    let config = bootstrap_config();
    for suite in short_code_suites() {
        let salt = vec![FILL; suite.lengths().short_code_salt.unwrap()];
        let zero = vec![0; salt.len()];
        let refusal = |salt: &[u8], iterations| {
            decode_short_code_registration(&registration_record(suite, salt, iterations), &config).err()
        };
        let iterations = Some(RecordRefusal::invalid("pbkdf_iterations"));
        if counts_in_a_row(suite) {
            assert_eq!(refusal(&salt, SESPAKE_PBKDF_ITERATIONS), None);
            assert_eq!(refusal(&salt, SESPAKE_PBKDF_ITERATIONS - 1), iterations);
            assert_eq!(refusal(&salt, SESPAKE_PBKDF_ITERATIONS + 1), iterations);
            assert_eq!(refusal(&zero, SESPAKE_PBKDF_ITERATIONS), Some(RecordRefusal::invalid("pbkdf_salt")));
        } else {
            for allowed in [MIN_PBKDF_ITERATIONS, MAX_PBKDF_ITERATIONS] {
                assert_eq!(refusal(&salt, allowed), None);
                assert_eq!(refusal(&zero, allowed), None);
            }
            for refused in [MIN_PBKDF_ITERATIONS - 1, MAX_PBKDF_ITERATIONS + 1] {
                assert_eq!(refusal(&salt, refused), iterations);
            }
        }
        let whole = registration_record(suite, &salt, SESPAKE_PBKDF_ITERATIONS);
        assert_eq!(whole[..=SUITE_AT], [0, 27, 0, 1, 0, u8::try_from(suite.value()).unwrap()]);
        for length in SUITE_AT + 1..whole.len() {
            let refused = decode_short_code_registration(&whole[..length], &config).unwrap_err();
            assert_eq!(refused.status, Status::InvalidRecord, "{length}");
        }
        let longer = [&whole[..], &[0]].concat();
        assert_eq!(decode_short_code_registration(&longer, &config).unwrap_err().status, Status::InvalidRecord);

        let iterations = NonZeroU32::new(SESPAKE_PBKDF_ITERATIONS).unwrap();
        let mut out = vec![0; whole.len()];
        for (salt, registration) in [(&salt[1..], &whole[..]), (&salt[..], &[][..])] {
            let record = ShortCodeRegistration { suite, salt, iterations, registration };
            assert_eq!(encode_short_code_registration(&record, &mut out), Err(Status::Internal));
            // It is a secret, which its form for the log leaves out.
            let shown = format!("{record:?}");
            assert!(shown.starts_with("ShortCodeRegistration") && !shown.contains("registration:"), "{shown}");
        }
    }
}

#[test]
fn a_new_device_takes_its_records_of_the_short_code_once_and_at_their_place() {
    for suite in short_code_suites() {
        let config = bootstrap_config();
        let mut before = memories(&config, PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut before);
        let mut disk = Disk::default();
        nodes[NEW].core.queue_record(super::store::StoreContent::DeviceKey).unwrap();
        issue_short(&mut nodes[NEW], &mut disk);
        let mut memory = Memory::new(&config, 0);
        let mut core = memory.core(config);
        for (kind, index, bytes) in &disk.records {
            load_at(&mut core, *kind, *index, bytes, SESSION_LOAD_PART).unwrap();
        }
        let own = disk
            .records
            .iter()
            .filter(|(kind, _, _)| matches!(kind, RecordKind::ShortCodeRegistration | RecordKind::ShortCodeFailures));
        let mut count = 0;
        for (kind, _, bytes) in own {
            count += 1;
            for index in [0, 1] {
                let mut memory = Memory::new(&config, 0);
                let mut other = memory.core(config);
                let first = load_at(&mut other, *kind, index, bytes, SESSION_LOAD_PART);
                assert_eq!(first.is_ok(), index == 0, "{kind:?} {index}");
                assert!(load_at(&mut other, *kind, index, bytes, SESSION_LOAD_PART).is_err(), "{kind:?} {index}");
            }
            let mut changed = bytes.clone();
            changed[FORM_AT] += 1;
            let mut memory = Memory::new(&config, 0);
            let refused = load_at(&mut memory.core(config), *kind, 0, &changed, SESSION_LOAD_PART);
            assert_eq!(refused, Err(Status::RecordTooNew), "{kind:?}");
        }
        assert_eq!(count, PAIR);
    }
}

/// Whether a new core that is given `records`, whole and in their order, refuses the last with
/// `INVALID_RECORD`, and takes each before it.
fn refuses_the_last(records: &[(RecordKind, &[u8])]) -> bool {
    let mut memory = Memory::new(&bootstrap_config(), 0);
    let mut core = memory.core(bootstrap_config());
    let (last, before) = records.split_last().unwrap();
    for (kind, bytes) in before {
        load(&mut core, *kind, bytes, bytes.len()).unwrap();
    }
    load(&mut core, last.0, last.1, last.1.len()) == Err(Status::InvalidRecord)
}

#[test]
fn a_registration_with_a_value_that_no_code_gives_is_refused_at_the_start() {
    for suite in short_code_suites() {
        let mut memories = memories(&bootstrap_config(), PAIR);
        let (mut nodes, _) = host_and_new_of(suite, &mut memories);
        let mut disk = Disk::default();
        issue_short(&mut nodes[NEW], &mut disk);
        let kind = RecordKind::ShortCodeRegistration;
        let good = disk.bytes_mut(kind).clone();
        assert!(!refuses_the_last(&[(kind, &good)]));

        let mut no_point = good.clone();
        *no_point.last_mut().unwrap() ^= 1;
        assert!(refuses_the_last(&[(kind, &no_point)]));
        if !counts_in_a_row(suite) {
            // `w0` is the first value of a registration of SPAKE2+, after all that stands before it.
            let salt = suite.lengths().short_code_salt.unwrap();
            let start = super::records::RECORD_HEADER_LENGTH + size_of::<u16>() + salt + size_of::<u32>();
            let mut above_the_order = good.clone();
            above_the_order[start..start + W0_LENGTH].fill(u8::MAX);
            assert!(refuses_the_last(&[(kind, &above_the_order)]));
        }
    }
}

#[test]
fn a_registration_of_another_cipher_suite_than_the_device_key_is_refused_at_the_start() {
    let [ours, other] = short_code_suites()[..] else {
        return;
    };
    for (suite, other) in [(ours, other), (other, ours)] {
        let records = |suite| {
            let mut memories = memories(&bootstrap_config(), PAIR);
            let (mut nodes, _) = host_and_new_of(suite, &mut memories);
            let mut disk = Disk::default();
            nodes[NEW].core.queue_record(super::store::StoreContent::DeviceKey).unwrap();
            issue_short(&mut nodes[NEW], &mut disk);
            let key = disk.bytes_mut(RecordKind::DeviceKey).clone();
            (key, disk.bytes_mut(RecordKind::ShortCodeRegistration).clone())
        };
        let ((key, good), (_, registration)) = (records(suite), records(other));
        let key = (RecordKind::DeviceKey, &key[..]);
        let registration = (RecordKind::ShortCodeRegistration, &registration[..]);
        assert!(!refuses_the_last(&[key, (RecordKind::ShortCodeRegistration, &good)]));
        assert!(refuses_the_last(&[key, registration]));
        assert!(refuses_the_last(&[registration, key]));

        // A device without a key makes one of the cipher suite of its printed code only.
        let mut memory = Memory::new(&bootstrap_config(), 0);
        let mut core = memory.core(bootstrap_config());
        load(&mut core, registration.0, registration.1, registration.1.len()).unwrap();
        core.add_entropy(&entropy(FILL)).unwrap();
        assert_eq!(core.generate_device_key(u32::from(suite.value())), Err(Status::InvalidRecord));
        assert_eq!(core.generate_device_key(u32::from(other.value())), Err(Status::WrongState));
    }
}

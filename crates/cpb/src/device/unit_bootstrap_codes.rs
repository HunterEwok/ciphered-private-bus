// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Bootstrapping codes: their forms and the table of open codes (format 8.1; api 7.2).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::bootstrap_codes::*;
use super::host_part::HostPart;
use super::log::KeyReference;
use super::names::Rule;
use super::session::MILLISECONDS_PER_SECOND;
use super::unit_group_support::{Bytes, TestGroup, key_pair};
use super::unit_support::built_suites;
use crate::codec::{CODE_SECRET_LENGTH, CipherSuite, LineIndex};
use crate::crypto::{Signer, suite_crypto};

/// The bytes of the secret of a test's code.
const SECRET_BYTE: u8 = 0x6D;
/// The bytes of the key reference of a host in a code.
const HOST_BYTE: u8 = 0x11;
/// The bytes of the key reference of a new device in a code.
const DEVICE_BYTE: u8 = 0x22;
/// The time at which a test opens its codes, in milliseconds.
const OPENED: u64 = 5000;
/// How long a code of the tests stays open, in seconds.
const VALID_SECONDS: u32 = 60;
/// The entries of a table of the tests.
const ENTRIES: usize = 2;

fn secret(byte: u8) -> CodeSecret {
    CodeSecret::new(&[byte; CODE_SECRET_LENGTH]).unwrap()
}

fn new_code(byte: u8) -> NewCode {
    NewCode {
        form: CodeForm::ByHost,
        new_device: KeyReference::NONE,
        number: KeyReference::new(&[byte; CODE_SECRET_LENGTH]).unwrap(),
        secret: OpenSecret::Long(secret(byte)),
        part: HostPart::OF_THIS_BUILD.unwrap(),
    }
}

fn table() -> Vec<CodeSlot> {
    (0..ENTRIES).map(|_| CodeSlot::default()).collect()
}

fn closes_at(opened: u64) -> u64 {
    opened.saturating_add(u64::from(VALID_SECONDS).saturating_mul(MILLISECONDS_PER_SECOND))
}

fn group_of(suite: CipherSuite) -> TestGroup {
    let (_, public) = key_pair(suite_crypto(suite).unwrap(), Signer::Device);
    TestGroup::new(suite, &[public], LineIndex::FIRST)
}

#[test]
fn each_form_of_a_code_is_read_as_written() {
    for suite in built_suites() {
        let hash = suite.lengths().hash;
        let (host, device) = (vec![HOST_BYTE; hash], vec![DEVICE_BYTE; hash]);
        let group = group_of(suite);
        let names = [
            (CodeForm::ByHost, CodeNames::ByHost { group: group.group(), host: &host, new_device: None }),
            (CodeForm::ByHostNamed, CodeNames::ByHost { group: group.group(), host: &host, new_device: Some(&device) }),
            (CodeForm::ByDevice, CodeNames::ByDevice { new_device: &device }),
        ];
        for (form, names) in names {
            let mut written = Bytes::default();
            write_code(suite, &secret(SECRET_BYTE), &names, &mut written).unwrap();
            let read = read_code(&written.0, suite).unwrap();
            assert_eq!(read.secret, [SECRET_BYTE; CODE_SECRET_LENGTH]);
            assert_eq!(read.names, names);
            assert_eq!(read.names.form(), form);
            assert_eq!(read.names.new_device(), (form != CodeForm::ByHost).then_some(&device[..]));
            let shown = format!("{:?}", [SECRET_BYTE; CODE_SECRET_LENGTH]);
            let read_shown = format!("{read:?}");
            assert!(read_shown.contains("names") && !read_shown.contains(shown.trim_matches(['[', ']'])));
            // Every cut and one byte more are refused.
            for length in 0..written.0.len() {
                assert!(read_code(&written.0[..length], suite).is_err());
            }
            written.0.push(0);
            assert_eq!(read_code(&written.0, suite), Err(Rule::Length));
        }
        // A message of another kind is no code.
        assert_eq!(read_code(&group.state, suite), Err(Rule::UnknownKind));
    }
}

#[test]
fn a_code_of_the_host_in_another_suite_is_refused() {
    for suite in built_suites() {
        for other in built_suites().into_iter().filter(|other| *other != suite) {
            let group = group_of(suite);
            let host = vec![HOST_BYTE; suite.lengths().hash];
            let names = CodeNames::ByHost { group: group.group(), host: &host, new_device: None };
            let mut written = Bytes::default();
            write_code(suite, &secret(SECRET_BYTE), &names, &mut written).unwrap();
            assert_eq!(read_code(&written.0, other), Err(Rule::CipherSuite));
        }
    }
}

#[test]
fn a_secret_has_the_length_of_the_format() {
    assert!(CodeSecret::new(&[SECRET_BYTE; CODE_SECRET_LENGTH - 1]).is_none());
    assert!(CodeSecret::new(&[SECRET_BYTE; CODE_SECRET_LENGTH + 1]).is_none());
    assert_eq!(format!("{:?}", secret(SECRET_BYTE)), "CodeSecret");
}

#[test]
fn the_table_holds_as_many_codes_as_it_has_entries() {
    let (mut table, mut codes) = (table(), OpenCodes::default());
    let first = codes.open(&mut table, new_code(1), OPENED, VALID_SECONDS).unwrap();
    // One code number opens once.
    assert_eq!(codes.open(&mut table, new_code(1), OPENED, VALID_SECONDS), Err(CodeRefusal::Repeated));
    let second = codes.open(&mut table, new_code(2), OPENED, VALID_SECONDS).unwrap();
    assert_ne!(first, second);
    assert!(!OpenCodes::has_room(&table));
    assert_eq!(codes.open(&mut table, new_code(3), OPENED, VALID_SECONDS), Err(CodeRefusal::Full));
    let slot = OpenCodes::by_id(&table, first).unwrap();
    assert!(OpenCodes::close(&mut table, slot, CodeCloseReason::Revoked, KeyReference::default()));
    assert!(!OpenCodes::close(&mut table, slot, CodeCloseReason::Revoked, KeyReference::default()));
    assert!(OpenCodes::by_id(&table, first).is_none());
    // Its place is free at once, before it is reported.
    assert!(OpenCodes::has_room(&table));
    codes.open(&mut table, new_code(3), OPENED, VALID_SECONDS).unwrap();
    assert_eq!(OpenCodes::take_closed(&mut table).map(|code| code.code_id), Some(first));
    OpenCodes::erase(&mut table);
    assert!((0..ENTRIES).all(|slot| OpenCodes::get(&table, slot).is_none()));
}

#[test]
fn a_code_closes_at_its_time_and_the_earliest_first() {
    let (mut table, mut codes) = (table(), OpenCodes::default());
    assert_eq!(OpenCodes::deadline(&table), None);
    codes.open(&mut table, new_code(1), OPENED + 1, VALID_SECONDS).unwrap();
    codes.open(&mut table, new_code(2), OPENED, VALID_SECONDS).unwrap();
    let deadline = closes_at(OPENED);
    assert_eq!(OpenCodes::deadline(&table), Some(deadline));
    assert_eq!(OpenCodes::passed(&table, deadline - 1), None);
    assert_eq!(OpenCodes::passed(&table, deadline), Some(1));
    // Both have passed a moment later: the earlier one comes first.
    assert_eq!(OpenCodes::passed(&table, deadline + 1), Some(1));
    assert!(OpenCodes::close(&mut table, 1, CodeCloseReason::TimePassed, KeyReference::default()));
    assert_eq!(OpenCodes::passed(&table, deadline + 1), Some(0));
}

#[test]
fn only_an_open_code_of_the_two_forms_of_a_host_is_one_it_issued() {
    let forms = [
        (CodeForm::ByHost, true),
        (CodeForm::ByHostNamed, true),
        (CodeForm::ByDevice, false),
        (CodeForm::Short, false),
    ];
    for (form, issued) in forms {
        let (mut table, mut codes) = (table(), OpenCodes::default());
        assert_eq!(OpenCodes::issued_by_host(&table), None);
        codes.open(&mut table, NewCode { form, ..new_code(1) }, OPENED, VALID_SECONDS).unwrap();
        assert_eq!(OpenCodes::issued_by_host(&table), issued.then_some(0), "{form:?}");
        assert!(OpenCodes::close(&mut table, 0, CodeCloseReason::OwnerKeyUpdated, KeyReference::NONE));
        assert_eq!(OpenCodes::issued_by_host(&table), None, "{form:?}");
    }
}

/// The reasons for which a code closes with no bootstrapping made with it.
const REASONS_WITHOUT_A_REQUEST: [CodeCloseReason; 4] = [
    CodeCloseReason::TimePassed,
    CodeCloseReason::FailedChecks,
    CodeCloseReason::Revoked,
    CodeCloseReason::OwnerKeyUpdated,
];

#[test]
fn a_code_that_closed_frees_its_place_before_it_is_told_whatever_closed_it() {
    for reason in REASONS_WITHOUT_A_REQUEST {
        let mut table: Vec<CodeSlot> = vec![CodeSlot::default()];
        let mut codes = OpenCodes { last_code_id: u32::MAX - 1 };
        let closed_as = |table: &mut [CodeSlot]| {
            assert!(OpenCodes::close(table, 0, reason, KeyReference::NONE));
        };
        let first = codes.open(&mut table, new_code(1), OPENED, VALID_SECONDS).unwrap();
        closed_as(&mut table);
        assert!(OpenCodes::has_room(&table), "{reason:?}");
        // The number of a code still to be told is given to no other.
        let mut codes = OpenCodes { last_code_id: first - 1 };
        let second = codes.open(&mut table, new_code(2), OPENED, VALID_SECONDS).unwrap();
        assert_eq!((first, second), (u32::MAX, 1));
        // A second one keeps the place while the first is not told, and none is lost.
        closed_as(&mut table);
        assert!(!OpenCodes::has_room(&table), "{reason:?}");
        let told = OpenCodes::take_closed(&mut table).unwrap();
        assert_eq!((told.code_id, told.reason), (first, reason));
        // The place of the second is free once the first is told, before the second is.
        assert!(OpenCodes::has_room(&table), "{reason:?}");
        let third = codes.open(&mut table, new_code(3), OPENED, VALID_SECONDS).unwrap();
        assert_eq!(OpenCodes::take_closed(&mut table).map(|code| code.code_id), Some(second));
        assert!(OpenCodes::take_closed(&mut table).is_none());
        assert_eq!(OpenCodes::by_id(&table, third), Some(0));
        closed_as(&mut table);
        OpenCodes::erase(&mut table);
        assert!(OpenCodes::take_closed(&mut table).is_none());
    }
}

#[test]
fn a_code_that_was_used_keeps_its_place_until_its_request_is_reported() {
    let device = KeyReference::new(&[DEVICE_BYTE; CODE_SECRET_LENGTH]).unwrap();
    let mut table: Vec<CodeSlot> = vec![CodeSlot::default()];
    let mut codes = OpenCodes::default();
    let used = codes.open(&mut table, new_code(1), OPENED, VALID_SECONDS).unwrap();
    assert!(OpenCodes::close(&mut table, 0, CodeCloseReason::Used, device));
    assert!(!OpenCodes::has_room(&table));
    assert!(OpenCodes::take_closed(&mut table).is_none());
    OpenCodes::request_reported(&mut table, 0);
    // Its place is free from then on, before the application is told of the code.
    assert!(OpenCodes::has_room(&table));
    let next = codes.open(&mut table, new_code(2), OPENED, VALID_SECONDS).unwrap();
    let told = OpenCodes::take_closed(&mut table).unwrap();
    assert_eq!((told.code_id, told.device, told.reason), (used, device, CodeCloseReason::Used));
    assert_eq!(OpenCodes::by_id(&table, next), Some(0));
    // One that is used while an earlier code of the place is not told keeps the place until that one is.
    assert!(OpenCodes::close(&mut table, 0, CodeCloseReason::Revoked, KeyReference::NONE));
    let later = codes.open(&mut table, new_code(3), OPENED, VALID_SECONDS).unwrap();
    assert!(OpenCodes::close(&mut table, 0, CodeCloseReason::Used, device));
    OpenCodes::request_reported(&mut table, 0);
    assert!(!OpenCodes::has_room(&table));
    let told: Vec<u32> = core::iter::from_fn(|| OpenCodes::take_closed(&mut table)).map(|code| code.code_id).collect();
    assert_eq!(told, [next, later]);
    assert!(OpenCodes::has_room(&table));
}

#[test]
fn the_time_of_a_code_does_not_pass_the_end_of_time() {
    let (mut table, mut codes) = (table(), OpenCodes::default());
    codes.open(&mut table, new_code(1), u64::MAX - 1, u32::MAX).unwrap();
    assert_eq!(OpenCodes::deadline(&table), Some(u64::MAX));
}

#[test]
fn a_number_is_never_zero_and_never_that_of_an_open_code() {
    let mut table = table();
    let mut codes = OpenCodes { last_code_id: u32::MAX - 1 };
    assert_eq!(codes.open(&mut table, new_code(1), OPENED, VALID_SECONDS), Ok(u32::MAX));
    assert_eq!(codes.open(&mut table, new_code(2), OPENED, VALID_SECONDS), Ok(1));
    let numbers = [0, 1].map(|slot| OpenCodes::get(&table, slot).unwrap().code_id());
    assert_eq!(numbers, [u32::MAX, 1]);
    // The numbers begin again while both are open: the next one passes over them.
    assert!(OpenCodes::close(&mut table, 0, CodeCloseReason::Revoked, KeyReference::default()));
    assert!(OpenCodes::take_closed(&mut table).is_some());
    let mut codes = OpenCodes { last_code_id: u32::MAX };
    assert_eq!(codes.open(&mut table, new_code(3), OPENED, VALID_SECONDS), Ok(2));
    assert!(OpenCodes::close(&mut table, 1, CodeCloseReason::Revoked, KeyReference::default()));
    assert!(OpenCodes::take_closed(&mut table).is_some());
    let mut codes = OpenCodes { last_code_id: 1 };
    assert_eq!(codes.open(&mut table, new_code(4), OPENED, VALID_SECONDS), Ok(3));
    let numbers = [0, 1].map(|slot| OpenCodes::get(&table, slot).unwrap().code_id());
    assert_eq!(numbers, [2, 3]);
}

#[test]
fn a_reason_for_the_end_of_a_code_has_the_value_of_its_place_in_the_header() {
    for (place, reason) in CodeCloseReason::ALL.into_iter().enumerate() {
        assert_eq!(usize::try_from(reason.value()), Ok(place), "{reason:?}");
    }
}

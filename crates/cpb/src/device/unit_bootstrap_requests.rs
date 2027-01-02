// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The record of an admission request (format 8.5; api A.3).

#![cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]

use super::bootstrap_codes::MAX_CODE_NOTE_LENGTH;
use super::bootstrap_requests::*;
use super::names::RecordKind;
use super::records::RecordHeader;
use super::unit_support::{built_suites, first_suite, test_config};
use crate::codec::{CipherSuite, DisplayName, MAX_DISPLAY_NAME_LENGTH};
use crate::status::Status;

/// The place of the request in the order of bootstrapping.
const ORDER: u32 = 7;
/// The bytes of the code number.
const NUMBER_BYTE: u8 = 0x31;
/// The bytes of the device key.
const KEY_BYTE: u8 = 0x42;
/// Where a record holds its cipher suite.
const SUITE_PLACE: core::ops::Range<usize> = 4..6;
/// Where a record holds its form.
const FORM_PLACE: core::ops::Range<usize> = 2..4;
/// The form of a record without a note.
const FORM_WITHOUT_NOTE: u16 = 1;
/// Bytes of the length of the note.
const NOTE_LENGTH_FIELD: usize = 1;
/// The bytes of the note.
const NOTE_BYTE: u8 = 0x53;

/// The record of a request of `suite` with a name of `name_length` bytes and no note, and its parts.
fn record(suite: CipherSuite, name_length: usize) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    record_with(suite, name_length, &[])
}

/// As [`record`], with the note `note`.
fn record_with(suite: CipherSuite, name_length: usize, note: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let number = vec![NUMBER_BYTE; suite.lengths().hash];
    let key = vec![KEY_BYTE; suite.lengths().device_key];
    let name = vec![b'n'; name_length];
    let mut out = vec![0; longest_admission_request_record(suite)];
    let request = AdmissionRequest {
        suite,
        order: ORDER,
        code_number: &number,
        device_key: &key,
        proposed_display_name: DisplayName(&name),
        code_note: note,
    };
    let length = encode_admission_request(&request, &mut out).unwrap();
    out.truncate(length);
    (out, number, key, name)
}

#[test]
fn a_request_is_read_as_written() {
    for suite in built_suites() {
        for name_length in [1, MAX_DISPLAY_NAME_LENGTH] {
            let (bytes, number, key, name) = record(suite, name_length);
            let header = RecordHeader::read(&bytes).unwrap();
            assert_eq!(header.check(RecordKind::AdmissionRequest), Ok(ADMISSION_REQUEST_FORM));
            let read = decode_admission_request(&bytes, &test_config()).unwrap();
            assert_eq!((read.suite, read.order), (suite, ORDER));
            assert_eq!((read.code_number, read.device_key), (&number[..], &key[..]));
            assert_eq!(read.proposed_display_name.0, name);
            assert!(read.code_note.is_empty());
        }
        let note = [NOTE_BYTE; MAX_CODE_NOTE_LENGTH];
        let (longest, ..) = record_with(suite, MAX_DISPLAY_NAME_LENGTH, &note);
        assert_eq!(longest.len(), longest_admission_request_record(suite));
        assert_eq!(decode_admission_request(&longest, &test_config()).unwrap().code_note, note);
    }
}

#[test]
fn a_record_of_the_form_without_a_note_ends_after_the_name() {
    let (mut bytes, ..) = record(first_suite(), MAX_DISPLAY_NAME_LENGTH);
    let with_note = decode_admission_request(&bytes, &test_config()).map(|request| (request.order, request.code_note));
    assert_eq!(with_note, Ok((ORDER, &[][..])));
    bytes[FORM_PLACE].copy_from_slice(&FORM_WITHOUT_NOTE.to_be_bytes());
    assert_eq!(decode_admission_request(&bytes, &test_config()).unwrap_err().field, "end");
    bytes.truncate(bytes.len() - NOTE_LENGTH_FIELD);
    let (header, read) =
        (RecordHeader::read(&bytes).unwrap(), decode_admission_request(&bytes, &test_config()).unwrap());
    assert_eq!(header.check(RecordKind::AdmissionRequest), Ok(FORM_WITHOUT_NOTE));
    assert_eq!((read.order, read.proposed_display_name.0.len()), (ORDER, MAX_DISPLAY_NAME_LENGTH));
    assert!(read.code_note.is_empty());
}

#[test]
fn a_note_longer_than_allowed_is_refused() {
    let (mut bytes, ..) = record(first_suite(), 1);
    let place = bytes.len() - NOTE_LENGTH_FIELD;
    bytes[place] = u8::try_from(MAX_CODE_NOTE_LENGTH + 1).unwrap();
    bytes.extend([NOTE_BYTE; MAX_CODE_NOTE_LENGTH + 1]);
    assert_eq!(decode_admission_request(&bytes, &test_config()).unwrap_err().field, "code_note_length");
}

#[test]
fn a_changed_length_is_refused() {
    let (mut bytes, ..) = record(first_suite(), 1);
    for length in super::records::RECORD_HEADER_LENGTH..bytes.len() {
        let refusal = decode_admission_request(&bytes[..length], &test_config()).unwrap_err();
        assert_eq!(refusal.status, Status::InvalidRecord);
    }
    bytes.push(0);
    assert_eq!(decode_admission_request(&bytes, &test_config()).unwrap_err().field, "end");
}

#[test]
fn a_suite_outside_the_configuration_is_refused() {
    let (mut bytes, ..) = record(first_suite(), 1);
    bytes[SUITE_PLACE].copy_from_slice(&u16::MAX.to_be_bytes());
    assert_eq!(decode_admission_request(&bytes, &test_config()).unwrap_err().field, "cipher_suite");
}

#[test]
fn a_record_that_does_not_fit_is_a_defect() {
    let suite = first_suite();
    let (bytes, number, key, name) = record(suite, 1);
    let request = AdmissionRequest {
        suite,
        order: ORDER,
        code_number: &number,
        device_key: &key,
        proposed_display_name: DisplayName(&name),
        code_note: &[],
    };
    let mut short = vec![0; bytes.len() - 1];
    assert_eq!(encode_admission_request(&request, &mut short), Err(Status::Internal));
    let cut = AdmissionRequest { code_number: &number[1..], ..request };
    assert_eq!(encode_admission_request(&cut, &mut vec![0; bytes.len()]), Err(Status::Internal));
}

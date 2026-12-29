// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `line_set`.

use super::super::writer::SliceWriter;
use super::*;

fn round_trip(indexes: &[u16], line_count: u16) -> (LineSetForm, Vec<u16>) {
    let mut buffer = [0_u8; 16_384];
    let mut writer = SliceWriter::new(&mut buffer);
    encode_line_set(&mut writer, &LineIndex::each_of(indexes), line_count).unwrap();
    let written = writer.as_written().to_vec();
    let mut reader = Reader::new(&written);
    let set = LineSet::read(&mut reader).unwrap();
    assert!(reader.is_empty());
    let shape = set.shape(line_count).unwrap();
    assert_eq!(shape.indexes, indexes.len());
    for index in indexes {
        assert!(set.contains(LineIndex::of(*index)));
    }
    (shape.form(line_count), set.indexes().map(LineIndex::get).collect())
}

#[test]
fn empty_set_is_three_empty_fields() {
    let (form, read) = round_trip(&[], 10);
    assert_eq!(form, LineSetForm::List);
    assert!(read.is_empty());
}

/// Format 5: the set of every line is one run; every line but one is at most two.
#[test]
fn every_line_is_one_run() {
    let all: Vec<u16> = (0..1000).collect();
    let (form, read) = round_trip(&all, 1000);
    assert_eq!(form, LineSetForm::Runs);
    assert_eq!(read, all);
    let all_but_one: Vec<u16> = (0..1000).filter(|i| *i != 500).collect();
    let (form, read) = round_trip(&all_but_one, 1000);
    assert_eq!(form, LineSetForm::Runs);
    assert_eq!(read, all_but_one);
}

#[test]
fn scattered_set_in_a_small_group_is_a_bitmap() {
    let scattered: Vec<u16> = (0..64).filter(|i| i % 2 == 0).collect();
    let (form, read) = round_trip(&scattered, 64);
    assert_eq!(form, LineSetForm::Bitmap);
    assert_eq!(read, scattered);
}

#[test]
fn a_few_indexes_are_a_list() {
    let (form, read) = round_trip(&[3, 9, 70], 200);
    assert_eq!(form, LineSetForm::List);
    assert_eq!(read, vec![3, 9, 70]);
}

/// A group state of the tests in which a scattered set takes the bitmap form.
const SMALL_GROUP: u16 = 16;
/// A group state of the tests in which the same set takes the list form.
const LARGE_GROUP: u16 = 200;

#[test]
fn another_form_than_the_shortest_is_malformed() {
    // {0, 1, 2}: 2k = 6 > 4r = 4, so no group state writes it as a list: refused when read.
    let bytes = [0, 6, 0, 0, 0, 1, 0, 2, 0, 0, 0, 0];
    assert_eq!(LineSet::read(&mut Reader::new(&bytes)), Err(DecodeError::malformed(LIST_PLACE)));
    // {0, 2, 4, 6, 8} as a list: the form in a large group state; in a small one b = 2 < 2k = 10,
    // and its form is the bitmap.
    let bytes = [0, 10, 0, 0, 0, 2, 0, 4, 0, 6, 0, 8, 0, 0, 0, 0];
    let set = LineSet::read(&mut Reader::new(&bytes)).unwrap();
    assert_eq!(set.shape(SMALL_GROUP), Err(DecodeError::malformed(FORM_PLACE)));
    assert!(set.shape(LARGE_GROUP).is_ok());
}

/// The bytes of the bitmap of the largest group state (format 5).
const LARGEST_BITMAP: usize = 8192;
/// A byte of a bitmap with every other line, from its first.
const EVERY_OTHER_LINE: u8 = 0xAA;
/// The last byte of that bitmap with index 65535 set too.
const WITH_THE_LAST_INDEX: u8 = 0xAB;

/// The bytes of a `LineSet` written as `bitmap`.
fn bitmap_set(bitmap: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0, 0, 0, 0];
    bytes.extend_from_slice(&u16::try_from(bitmap.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(bitmap);
    bytes
}

#[test]
fn what_no_group_state_writes_is_malformed_when_read() {
    let refused = |bytes: &[u8], place: Place| {
        assert_eq!(LineSet::read(&mut Reader::new(bytes)), Err(DecodeError::malformed(place)), "{bytes:?}");
    };
    // Index 65535, in a list and in a bitmap whose form is right.
    refused(&[0, 2, 0xFF, 0xFF, 0, 0, 0, 0], LIST_PLACE);
    let mut largest = vec![EVERY_OTHER_LINE; LARGEST_BITMAP];
    assert!(LineSet::read(&mut Reader::new(&bitmap_set(&largest))).is_ok());
    *largest.last_mut().unwrap() = WITH_THE_LAST_INDEX;
    refused(&bitmap_set(&largest), BITMAP_PLACE);
    // The empty set in a bitmap.
    refused(&bitmap_set(&[0]), BITMAP_PLACE);
    // Runs where 2k <= 4r: {0} is a list in every group state.
    refused(&[0, 0, 0, 4, 0, 0, 0, 1, 0, 0], RUNS_PLACE);
    // A bitmap where 4r < b: {0, 1, 2, 3} in 8 bytes is runs.
    refused(&bitmap_set(&[0xF0, 0, 0, 0, 0, 0, 0, 0]), BITMAP_PLACE);
    // A bitmap where 2k <= 4r and 2k <= b: {0, 2} in 4 bytes is a list.
    refused(&bitmap_set(&[0xA0, 0, 0, 0]), BITMAP_PLACE);
}

#[test]
fn two_fields_or_disorder_are_malformed() {
    let two_fields = [0, 2, 0, 1, 0, 4, 0, 3, 0, 1, 0, 0];
    assert_eq!(LineSet::read(&mut Reader::new(&two_fields)), Err(DecodeError::malformed(FORM_PLACE)));
    let descending = [0, 4, 0, 2, 0, 1, 0, 0, 0, 0];
    assert_eq!(LineSet::read(&mut Reader::new(&descending)), Err(DecodeError::malformed(LIST_PLACE)));
    let adjacent_runs = [0, 0, 0, 8, 0, 0, 0, 2, 0, 2, 0, 1, 0, 0];
    assert_eq!(LineSet::read(&mut Reader::new(&adjacent_runs)), Err(DecodeError::malformed(RUNS_PLACE)));
    let empty_run = [0, 0, 0, 4, 0, 5, 0, 0, 0, 0];
    assert_eq!(LineSet::read(&mut Reader::new(&empty_run)), Err(DecodeError::malformed(RUNS_PLACE)));
}

#[test]
fn bits_at_or_above_line_count_are_malformed() {
    // line_count 9: b = 2; bit 9 is set.
    let bytes = [0, 0, 0, 0, 0, 2, 0xAA, 0x40];
    let set = LineSet::read(&mut Reader::new(&bytes)).unwrap();
    assert_eq!(set.shape(9), Err(DecodeError::malformed(BITMAP_PLACE)));
}

#[test]
fn a_set_given_otherwise_the_second_time_is_refused() {
    const LINES: u16 = 200;
    let first_pass = 0;
    let refused = |first: &[u16], second: &[u16]| {
        let calls = core::cell::Cell::new(first_pass);
        let indexes = || {
            let pass = calls.replace(calls.get() + 1);
            if pass == first_pass { first.iter() } else { second.iter() }.copied().map(LineIndex::of)
        };
        let mut buffer = [0_u8; 64];
        encode_line_set_of(&mut SliceWriter::new(&mut buffer), indexes, LINES).map_err(|error| error.problem)
    };
    // Given the same twice, the set is written.
    assert_eq!(refused(&[1, 2, 4], &[1, 2, 4]), Ok(()));
    // Every other line of the first hundred takes the bitmap, whose length the count leaves alone.
    let every_other: Vec<u16> = (0..LINES / 2).step_by(2).collect();
    let one_fewer = &every_other[..every_other.len() - 1];
    // More, fewer, out of order, outside the group state, or other runs.
    for (first, second) in [
        (&every_other[..], one_fewer),
        (&[1], &[1, 0]),
        (&[1][..], &[1, 2][..]),
        (&[1, 2], &[1]),
        (&[1, 9], &[9, 1]),
        (&[1], &[LINES]),
        (&[1, 2, 3, 4, 5, 6, 7], &[1, 2, 3, 4, 5, 6, 8]),
    ] {
        assert_eq!(refused(first, second), Err(EncodeProblem::FieldLength), "{first:?} then {second:?}");
    }
}

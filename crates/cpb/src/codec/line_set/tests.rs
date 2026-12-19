// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `line_set`.

use super::super::writer::SliceWriter;
use super::*;

fn round_trip(indexes: &[u16], line_count: u16) -> (LineSetForm, Vec<u16>) {
    let mut buffer = [0_u8; 16_384];
    let mut writer = SliceWriter::new(&mut buffer);
    encode_line_set(&mut writer, indexes, line_count).unwrap();
    let written = writer.as_written().to_vec();
    let mut reader = Reader::new(&written);
    let set = LineSet::read(&mut reader).unwrap();
    assert!(reader.is_empty());
    let shape = set.shape(line_count).unwrap();
    assert_eq!(shape.indexes, indexes.len());
    for index in indexes {
        assert!(set.contains(*index));
    }
    (shape.form(line_count), set.indexes().collect())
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

#[test]
fn another_form_than_the_shortest_is_malformed() {
    // {0, 1, 2} in 200 lines: 2k = 6 > 4r = 4, and 4r = 4 < b = 25, so its form is runs.
    // Written as a list it must be refused.
    let bytes = [0, 6, 0, 0, 0, 1, 0, 2, 0, 0, 0, 0];
    let set = LineSet::read(&mut Reader::new(&bytes)).unwrap();
    assert_eq!(set.shape(200), Err(DecodeError::malformed(FORM_PLACE)));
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

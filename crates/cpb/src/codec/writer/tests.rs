// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `writer`.

use super::*;

const PLACE: Place = Place::new("Test", "field", "2.1");

#[test]
fn slice_writer_refuses_what_does_not_fit() {
    let mut buffer = [0_u8; 3];
    let mut writer = SliceWriter::new(&mut buffer);
    assert_eq!(put_u16(&mut writer, 0x0102, PLACE), Ok(()));
    assert_eq!(put_u16(&mut writer, 0x0304, PLACE), Err(EncodeError::new(EncodeProblem::BufferTooSmall, PLACE)));
    assert_eq!(put_u8(&mut writer, 0x03, PLACE), Ok(()));
    assert_eq!(writer.as_written(), &[1, 2, 3]);
}

#[test]
fn fixed_field_takes_only_its_length() {
    let mut counter = Counter::new();
    assert_eq!(put_fixed(&mut counter, &[1, 2], 3, PLACE), Err(EncodeError::new(EncodeProblem::FieldLength, PLACE)));
    assert_eq!(put_fixed(&mut counter, &[1, 2, 3], 3, PLACE), Ok(()));
    assert_eq!(put_u32(&mut counter, 1, PLACE), Ok(()));
    assert_eq!(counter.total(), 7);
}

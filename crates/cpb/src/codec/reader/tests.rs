// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `reader`.

use super::*;

const PLACE: Place = Place::new("Test", "field", "2.1");

#[test]
fn reads_numbers_most_significant_byte_first() {
    let bytes = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18];
    let mut reader = Reader::new(&bytes);
    assert_eq!(reader.u8(PLACE), Ok(0x01));
    assert_eq!(reader.u16(PLACE), Ok(0x0203));
    assert_eq!(reader.u24(PLACE), Ok(0x0004_0506));
    assert_eq!(reader.u32(PLACE), Ok(0x0708_090A));
    assert_eq!(reader.u64(PLACE), Ok(0x0B0C_0D0E_0F10_1112));
    assert!(reader.is_empty());
}

#[test]
fn short_input_is_malformed_and_consumes_nothing() {
    let bytes = [1, 2, 3];
    let mut reader = Reader::new(&bytes);
    assert_eq!(reader.u32(PLACE), Err(DecodeError::malformed(PLACE)));
    assert_eq!(reader.remaining(), 3);
    assert_eq!(reader.bytes(4, PLACE), Err(DecodeError::malformed(PLACE)));
    assert_eq!(reader.bytes(3, PLACE), Ok(&bytes[..]));
}

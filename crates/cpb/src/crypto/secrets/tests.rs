// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `secrets`.

use super::super::drbg::OUTPUT_LENGTH;
use super::*;
use crate::codec::CODE_SECRET_LENGTH;
use crate::device::random::MIN_ENTROPY_LENGTH;

/// A byte that the secrets below are filled with, to be looked for in their `Debug`.
const MARK: u8 = 0xA7;

fn shows_no_secret(debug: &str) {
    let mark = format!("{MARK}");
    let mark_hex = format!("{MARK:x}");
    assert!(!debug.contains(&mark) && !debug.to_lowercase().contains(&mark_hex), "{debug}");
}

#[test]
fn debug_of_every_secret_type_shows_only_its_name() {
    let drbg = HmacDrbg::from_state([MARK; OUTPUT_LENGTH], [MARK; OUTPUT_LENGTH], 1);
    shows_no_secret(&format!("{drbg:?}"));
    assert_eq!(format!("{drbg:?}"), "HmacDrbg");
    let keys = PacketKeys::filled_for_tests(MARK);
    shows_no_secret(&format!("{keys:?}"));
    assert_eq!(format!("{keys:?}"), "PacketKeys");
    let code = CodeSecret::new(&[MARK; CODE_SECRET_LENGTH]).unwrap();
    shows_no_secret(&format!("{code:?}"));
    assert_eq!(format!("{code:?}"), "CodeSecret");
    let short_code = ShortCodeKeys::filled_for_tests(MARK);
    shows_no_secret(&format!("{short_code:?}"));
    assert_eq!(format!("{short_code:?}"), "ShortCodeKeys");
    // The source of random values, with bytes waiting as they came and then with its generators.
    let mut random = RandomSource::new();
    random.add_entropy(&[MARK; MIN_ENTROPY_LENGTH - 1]).unwrap();
    shows_no_secret(&format!("{random:?}"));
    assert_eq!(format!("{random:?}"), "RandomSource");
    random.load(HmacDrbg::from_state([MARK; OUTPUT_LENGTH], [MARK; OUTPUT_LENGTH], 1));
    random.add_entropy(&[MARK; MIN_ENTROPY_LENGTH]).unwrap();
    shows_no_secret(&format!("{random:?}"));
    assert_eq!(format!("{random:?}"), "RandomSource");
}

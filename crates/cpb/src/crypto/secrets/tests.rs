// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `secrets`.

use super::super::drbg::OUTPUT_LENGTH;
use super::*;
use crate::codec::CODE_SECRET_LENGTH;
use crate::device::random::MIN_ENTROPY_LENGTH;

/// A byte that the secrets below are filled with, to be looked for in their `Debug`.
const MARK: u8 = 0xA7;
/// The digits of a short bootstrapping code that write [`MARK`] in decimal, again and again.
const MARKED_DIGITS: &[u8] = b"16716716";
/// The bytes of a secret of a length that depends on the suite.
const VALUE_LENGTH: usize = 48;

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
    let digits = ShortCodeDigits::new(MARKED_DIGITS, MARKED_DIGITS.len()).unwrap();
    assert_eq!(format!("{digits:?}"), "ShortCodeDigits");
    let mut value = SecretValue::<VALUE_LENGTH>::new();
    value.of_length(VALUE_LENGTH).unwrap().fill(MARK);
    shows_no_secret(&format!("{value:?}"));
    assert_eq!(format!("{value:?}"), "SecretValue");
}

#[test]
fn debug_of_a_text_sealed_in_parts_shows_its_length_and_none_of_its_key() {
    for crypto in crate::codec::REGISTERED_SUITES.into_iter().filter_map(crate::crypto::suite_crypto) {
        let lengths = crypto.suite().lengths();
        let (key, nonce) = (vec![MARK; lengths.aead_key], vec![MARK; lengths.aead_nonce]);
        let mut stream = crypto.aead_stream(&key, &nonce, &[MARK]).unwrap();
        let mut part = [MARK; VALUE_LENGTH];
        stream.seal_part(&mut part).unwrap();
        let debug = format!("{stream:?}");
        shows_no_secret(&debug);
        assert_eq!(debug, format!("AeadStream {{ text_length: {VALUE_LENGTH}, .. }}"), "{:?}", crypto.suite());
    }
}

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `mgm`.

use super::*;

/// `x` and `x^127` as field elements.
const X: u128 = 2;
const X_TO_127: u128 = 1 << 127;

#[test]
fn multiplication_reduces_by_the_polynomial_of_the_mode() {
    // x^127 · x = x^128 = x^7 + x^2 + x + 1.
    assert_eq!(multiply(X_TO_127, X), REDUCTION);
    assert_eq!(multiply(X, X_TO_127), REDUCTION);
    assert_eq!(multiply(1, u128::MAX), u128::MAX);
    assert_eq!(multiply(0, u128::MAX), 0);
}

#[test]
fn each_half_counts_modulo_two_to_the_64() {
    let mut block = [0xFF; BLOCK_LENGTH];
    increment_half(&mut block, HALF_BLOCK);
    assert_eq!(block[..HALF_BLOCK], [0xFF; HALF_BLOCK]);
    assert_eq!(block[HALF_BLOCK..], [0; HALF_BLOCK]);
    increment_half(&mut block, 0);
    assert_eq!(block, [0; BLOCK_LENGTH]);
}

/// Bytes of a Kuznyechik key.
const KEY_LENGTH: usize = 32;
/// Bytes of the associated data of the length tests.
const SOME_DATA: usize = 3;

#[test]
fn a_seal_or_open_of_nothing_at_all_is_refused_before_any_byte_changes() {
    use kuznyechik::Kuznyechik;
    use kuznyechik::cipher::KeyInit;
    let cipher = Kuznyechik::new_from_slice(&[1; KEY_LENGTH]).unwrap();
    let nonce = [0; BLOCK_LENGTH];
    // No associated data and no text: `|A| + |P| = 0` (RFC 9058, Section 4.1).
    let mut buffer = [0; BLOCK_LENGTH];
    assert_eq!(seal(&cipher, &nonce, &[], &mut buffer), Err(CryptoError::Length));
    assert_eq!(buffer, [0; BLOCK_LENGTH]);
    assert_eq!(open(&cipher, &nonce, &[], &mut buffer), Err(CryptoError::Length));
    // With associated data only, both work.
    let data = [0; SOME_DATA];
    seal(&cipher, &nonce, &data, &mut buffer).unwrap();
    open(&cipher, &nonce, &data, &mut buffer).unwrap();
}

#[test]
fn the_length_block_holds_both_lengths_in_bits() {
    let bytes = |length: usize| u64::try_from(length).unwrap();
    let lengths = length_block(bytes(SOME_DATA), bytes(BLOCK_LENGTH)).unwrap();
    let bits = |length: usize| bytes(length) * BITS_PER_BYTE;
    assert_eq!(lengths[..HALF_BLOCK], bits(SOME_DATA).to_be_bytes());
    assert_eq!(lengths[HALF_BLOCK..], bits(BLOCK_LENGTH).to_be_bytes());
}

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

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `xwing`.

use super::*;

#[test]
fn the_lengths_add_up_as_in_the_draft() {
    assert_eq!(MLKEM_PUBLIC_KEY_LENGTH.checked_add(X25519_LENGTH), Some(PUBLIC_KEY_LENGTH));
    assert_eq!(MLKEM_CIPHERTEXT_LENGTH.checked_add(X25519_LENGTH), Some(ENCAPSULATION_LENGTH));
    assert_eq!(MLKEM_RANDOMNESS_LENGTH.checked_add(X25519_LENGTH), Some(ENCAPSULATION_RANDOMNESS_LENGTH));
}

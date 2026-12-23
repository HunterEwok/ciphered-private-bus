// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `mldsa::rustcrypto`.

use ml_dsa::MlDsa44;
use rand_core::TryRng as _;

use super::super::{EMPTY_CONTEXT, SEED_LENGTH};
use super::*;

/// The seed of the key of the tests, and the byte of its `rnd`.
const SEED_BYTE: u8 = 7;
const RANDOMNESS_BYTE: u8 = 9;

/// When the crate asks for the randomness of a signature a second time, or in another length,
/// the source refuses, and the signature fails with an error: no signature over zeros, no
/// panic.
#[test]
fn randomness_asked_twice_or_in_another_length_fails_the_signature() {
    let key = signing_key::<MlDsa44>(&seed_of(&[SEED_BYTE; SEED_LENGTH]).unwrap());
    let expanded = key.expanded_key();
    let mu = expanded
        .verifying_key()
        .compute_mu(
            |hash| {
                hash.update(b"signature content");
                Ok(())
            },
            EMPTY_CONTEXT,
        )
        .unwrap();
    let drawn = [RANDOMNESS_BYTE; RANDOMNESS_LENGTH];
    let mut source = OneShotRandom::new(&drawn);
    let mut taken = [0; RANDOMNESS_LENGTH];
    source.try_fill_bytes(&mut taken).unwrap();
    assert!(expanded.sign_mu_randomized(&mu, &mut source).is_err());
    let shorter = [RANDOMNESS_BYTE; RANDOMNESS_LENGTH - 1];
    assert!(expanded.sign_mu_randomized(&mu, &mut OneShotRandom::new(&shorter)).is_err());
    let longer = [RANDOMNESS_BYTE; RANDOMNESS_LENGTH + 1];
    assert!(expanded.sign_mu_randomized(&mu, &mut OneShotRandom::new(&longer)).is_err());
    // The bytes it was given, once and in their length, sign.
    assert!(expanded.sign_mu_randomized(&mu, &mut OneShotRandom::new(&drawn)).is_ok());
}

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `session`.

use super::*;
use crate::codec::REGISTERED_SUITES;

#[test]
fn what_the_core_draws_at_once_fits_its_buffer_in_every_suite() {
    for suite in REGISTERED_SUITES {
        let Some(crypto) = suite_crypto(suite) else { continue };
        let lengths = crypto.private_lengths();
        assert!(lengths.kem_seed <= MAX_DRAWN_BYTES);
        assert!(lengths.kem_encapsulation_randomness <= MAX_DRAWN_BYTES);
        assert!(lengths.signature(Signer::Device).randomness <= MAX_DRAWN_BYTES);
    }
}

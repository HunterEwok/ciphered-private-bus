// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `one_shot_random`.

use super::*;

/// Bytes the core drew.
const DRAWN: [u8; 3] = [0xA1, 0xB2, 0xC3];

#[test]
fn gives_its_bytes_once_and_only_in_their_length() {
    let drawn = DRAWN;
    let mut source = OneShotRandom::new(&drawn);
    let mut out = [0; DRAWN.len()];
    assert!(source.try_fill_bytes(&mut out).is_ok());
    assert_eq!(out, drawn);
    assert!(source.try_fill_bytes(&mut out).is_err());
    let mut shorter = [0; DRAWN.len() - 1];
    assert!(OneShotRandom::new(&drawn).try_fill_bytes(&mut shorter).is_err());
    assert!(OneShotRandom::new(&drawn).try_next_u32().is_err());
    assert!(OneShotRandom::new(&drawn).try_next_u64().is_err());
}

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Helpers of the unit tests of the cryptography.

/// Characters of one byte written in hexadecimal.
const HEX_DIGITS_PER_BYTE: usize = 2;
/// The base of hexadecimal.
const HEX_RADIX: u32 = 16;

/// The bytes of a hexadecimal string.
pub(super) fn hex(text: &str) -> Vec<u8> {
    let text = text.trim();
    assert_eq!(text.len() % HEX_DIGITS_PER_BYTE, 0, "odd hexadecimal string");
    text.as_bytes()
        .chunks_exact(HEX_DIGITS_PER_BYTE)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), HEX_RADIX).unwrap())
        .collect()
}

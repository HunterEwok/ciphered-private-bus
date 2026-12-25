// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the person reads on the standard output.

use std::io::{self, Write};

use cpb::device::log::KeyReference;

use crate::failure::Failure;
use crate::files::SecretBytes;

/// Bytes of a key reference that are shown where a whole one is too long to read.
const SHOWN_REFERENCE_BYTES: usize = 8;

/// Prints one line.
pub(crate) fn say(line: impl core::fmt::Display) -> Result<(), Failure> {
    let mut out = io::stdout().lock();
    writeln!(out, "{line}").and_then(|()| out.flush()).map_err(|error| {
        Failure::system("The program can no longer print and stops.", "write to the standard output", error)
    })
}

/// Text that another device chose, in quotation marks and with every character that is not
/// printed written as an escape, so that it cannot move the cursor or imitate the program.
pub(crate) fn quoted(text: &[u8]) -> String {
    format!("{:?}", String::from_utf8_lossy(text))
}

/// Bytes in hexadecimal digits.
pub(crate) fn hexadecimal(bytes: &[u8]) -> String {
    use core::fmt::Write;

    bytes.iter().fold(String::new(), |mut digits, byte| {
        // Writing into a string does not fail.
        let _ = write!(digits, "{byte:02x}");
        digits
    })
}

/// The bytes that hexadecimal digits write, blanks left out; `None` for any other text. They may be a
/// secret, so no copy of them stays in memory.
pub(crate) fn from_hexadecimal(text: &str) -> Option<SecretBytes> {
    let digits = || text.chars().filter(|character| !character.is_whitespace());
    let count = digits().count();
    if !count.is_multiple_of(DIGITS_IN_BYTE) {
        return None;
    }
    let mut bytes = SecretBytes::zeroed(count.div_euclid(DIGITS_IN_BYTE));
    let mut values =
        digits().map(|character| character.to_digit(HEXADECIMAL).and_then(|digit| u8::try_from(digit).ok()));
    for byte in bytes.as_mut_slice() {
        *byte = (values.next()?? << BITS_IN_DIGIT) | values.next()??;
    }
    Some(bytes)
}

/// The base of the hexadecimal digits.
const HEXADECIMAL: u32 = 16;
/// Hexadecimal digits of one byte.
const DIGITS_IN_BYTE: usize = 2;
/// Bits of one hexadecimal digit.
const BITS_IN_DIGIT: u32 = 4;

/// The beginning of the key reference of a device, in hexadecimal digits.
pub(crate) fn short_reference(device: &KeyReference) -> String {
    hexadecimal(device.as_bytes().get(..SHOWN_REFERENCE_BYTES).unwrap_or_default())
}

#[cfg(test)]
#[path = "unit_screen.rs"]
mod unit_screen;

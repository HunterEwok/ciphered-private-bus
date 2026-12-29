// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The numbers of the message format as `docs/spec/format.toml` gives them, read when the tests are built: those that
//! the C interface does not have as constants.

const FORMAT: &[u8] = include_bytes!("../../../docs/spec/format.toml");
/// What stands before the name of a number, and between it and the value.
const BEFORE_THE_NAME: &[u8] = b"[numbers.";
const BEFORE_THE_VALUE: &[u8] = b"]\nvalue = ";
const DIGIT_SEPARATOR: u8 = b'_';
const DECIMAL_BASE: usize = 10;

/// The most bytes that a later minor version adds to one message (format 3.3).
pub const MAX_TAIL_LENGTH: usize = number(b"max_tail_length");

/// The number called `name`. A name that the format does not have stops the build.
#[expect(clippy::panic, reason = "only a constant calls it, so the panic is an error of the build")]
const fn number(name: &[u8]) -> usize {
    let mut rest = FORMAT;
    while let Some((_, next)) = rest.split_first() {
        if let Some(value) = value_of(rest, name) {
            return decimal(value);
        }
        rest = next;
    }
    panic!("docs/spec/format.toml has no such number");
}

/// What follows from the value of the number called `name` on, if `text` begins with that number.
const fn value_of<'text>(text: &'text [u8], name: &[u8]) -> Option<&'text [u8]> {
    let Some(text) = after(text, BEFORE_THE_NAME) else { return None };
    let Some(text) = after(text, name) else { return None };
    after(text, BEFORE_THE_VALUE)
}

/// What follows `expected` in `text`, if `text` begins with it.
const fn after<'text>(mut text: &'text [u8], mut expected: &[u8]) -> Option<&'text [u8]> {
    while let Some((next, expected_after)) = expected.split_first() {
        match text.split_first() {
            Some((byte, text_after)) if *byte == *next => text = text_after,
            _ => return None,
        }
        expected = expected_after;
    }
    Some(text)
}

/// The decimal number that `text` begins with.
const fn decimal(mut text: &[u8]) -> usize {
    let mut value = 0;
    while let Some((byte, after)) = text.split_first() {
        if byte.is_ascii_digit() {
            value = value * DECIMAL_BASE + (*byte - b'0') as usize;
        } else if *byte != DIGIT_SEPARATOR {
            break;
        }
        text = after;
    }
    value
}

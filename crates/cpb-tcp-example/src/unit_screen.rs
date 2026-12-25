// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

use super::*;

fn read(text: &str) -> Option<Vec<u8>> {
    from_hexadecimal(text).map(|bytes| bytes.as_slice().to_vec())
}

#[test]
fn hexadecimal_digits_are_read_back() {
    let bytes = [0x00, 0x7f, 0xff, 0x10];
    assert_eq!(hexadecimal(&bytes), "007fff10");
    assert_eq!(read(" 007F ff10\n"), Some(bytes.to_vec()));
    for wrong in ["0", "0g", "+1", "\u{e9}0"] {
        assert_eq!(read(wrong), None, "{wrong}");
    }
}

#[test]
fn text_of_another_device_cannot_move_the_cursor_or_end_its_quotation() {
    assert_eq!(quoted("\u{e9}".as_bytes()), "\"\u{e9}\"");
    assert_eq!(quoted(b"\x1b[2J\r\n\"done"), r#""\u{1b}[2J\r\n\"done""#);
    assert_eq!(quoted("a\u{202e}b".as_bytes()), r#""a\u{202e}b""#);
    assert_eq!(quoted(&[0xff]), "\"\u{fffd}\"");
}

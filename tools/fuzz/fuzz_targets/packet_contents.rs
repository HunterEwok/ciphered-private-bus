// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Reads any bytes as the plaintext of an opened packet. A content that is read is written again as it
//! was. Bytes that change a sealed packet never reach this reader, so it is given the plaintext itself.

#![no_main]

use cpb::codec::PacketContent;
use cpb_fuzz::{assert_written_as_read, suite_and_bytes};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Some((suite, plaintext)) = suite_and_bytes(input) else { return };
    if let Ok(content) = PacketContent::decode(plaintext, suite) {
        assert_written_as_read(plaintext, |writer| content.encode(suite, writer));
    }
});

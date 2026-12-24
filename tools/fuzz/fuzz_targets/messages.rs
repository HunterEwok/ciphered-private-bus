// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Reads any bytes as a message from the network. A message that is read is written again as it was.

#![no_main]

use cpb::codec::AnyMessage;
use cpb_fuzz::{assert_written_as_read, suite_and_bytes};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Some((suite, bytes)) = suite_and_bytes(input) else { return };
    if let Ok(message) = AnyMessage::decode(bytes, suite) {
        assert_written_as_read(bytes, |writer| message.encode(suite, writer));
    }
});

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! What the fuzz targets share: how an input names its cipher suite, and the check that what was read
//! is written again as it was.

use cpb::codec::{CipherSuite, EncodeError, REGISTERED_SUITES, SliceWriter};

/// Splits an input into the cipher suite of the receiver, which the first byte names by its place in
/// [`REGISTERED_SUITES`], and the bytes the receiver is given.
#[must_use]
pub fn suite_and_bytes(input: &[u8]) -> Option<(CipherSuite, &[u8])> {
    let (place, bytes) = input.split_first()?;
    let suite = REGISTERED_SUITES[usize::from(*place) % REGISTERED_SUITES.len()];
    Some((suite, bytes))
}

/// Checks that `write` gives the bytes a value was read from: every value has one encoding (format 2).
///
/// # Panics
///
/// The value is not written, or other bytes are written.
pub fn assert_written_as_read(read: &[u8], write: impl FnOnce(&mut SliceWriter<'_>) -> Result<(), EncodeError>) {
    let mut buffer = vec![0; read.len()];
    let mut writer = SliceWriter::new(&mut buffer);
    write(&mut writer).expect("what was read has an encoding of the same length");
    assert_eq!(writer.as_written(), read, "what was read is written as it was");
}

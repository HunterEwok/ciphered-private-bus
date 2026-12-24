// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Messages of the bus on a TCP connection, which carries bytes without boundaries: before each
//! message stands its length. This is the choice of this example, not a rule of the bus.

use std::io::{self, Read, Write};

/// Bytes of the length before a message: an unsigned number, the most significant byte first.
const LENGTH_PREFIX: usize = size_of::<u32>();
/// The longest message this program sends or takes, in bytes. A message of the group this program
/// makes is far shorter (format 13.4).
pub(crate) const LONGEST_MESSAGE: usize = 64 * 1024;

/// Writes `message` with its length before it, in one call, so that TCP can carry both in one segment.
pub(crate) fn write_message(connection: &mut impl Write, message: &[u8]) -> io::Result<()> {
    let length = u32::try_from(message.len()).map_err(io::Error::other)?;
    let mut bytes = Vec::with_capacity(LENGTH_PREFIX.saturating_add(message.len()));
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(message);
    connection.write_all(&bytes)
}

/// Reads the next message; `None` once the other side has closed the connection between messages.
///
/// # Errors
///
/// `InvalidData` for a length that no message has, after which nothing on the connection can be read;
/// `UnexpectedEof` if the connection ended within a message.
pub(crate) fn read_message(connection: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut prefix = [0; LENGTH_PREFIX];
    let (first, rest) = prefix.split_at_mut(1);
    if read_some(connection, first)? == 0 {
        return Ok(None);
    }
    connection.read_exact(rest)?;
    let length = u32::from_be_bytes(prefix);
    let expected = usize::try_from(length).map_err(io::Error::other)?;
    if expected == 0 || expected > LONGEST_MESSAGE {
        let text = format!("a message of {length} bytes is announced, and one has 1 to {LONGEST_MESSAGE}");
        return Err(io::Error::new(io::ErrorKind::InvalidData, text));
    }
    // The memory grows with the bytes that came, not with the length that was announced.
    let mut message = Vec::new();
    connection.take(u64::from(length)).read_to_end(&mut message)?;
    if message.len() < expected {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(Some(message))
}

fn read_some(connection: &mut impl Read, place: &mut [u8]) -> io::Result<usize> {
    loop {
        match connection.read(place) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

#[cfg(test)]
#[path = "unit_frame.rs"]
mod unit_frame;

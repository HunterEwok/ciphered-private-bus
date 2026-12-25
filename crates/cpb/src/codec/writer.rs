// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Writing fields in network byte order (format 2.1) to any sink of bytes: a buffer, a counter
//! of the length, or later a hash or a signature that reads its input as a stream.

use super::error::{EncodeError, EncodeProblem, Place};
use super::numbers::is_group_state_number;

/// Where written bytes go.
pub trait Sink {
    /// Appends `bytes`.
    ///
    /// # Errors
    ///
    /// The sink cannot take more bytes; `place` names what was being written.
    fn put(&mut self, bytes: &[u8], place: Place) -> Result<(), EncodeError>;
}

/// Writes into a fixed buffer and refuses what does not fit.
#[derive(Debug)]
pub struct SliceWriter<'b> {
    buffer: &'b mut [u8],
    used: usize,
}

impl<'b> SliceWriter<'b> {
    /// A writer that fills `buffer` from its start.
    pub const fn new(buffer: &'b mut [u8]) -> Self {
        Self { buffer, used: 0 }
    }

    /// The number of bytes written.
    #[must_use]
    pub(crate) const fn written(&self) -> usize {
        self.used
    }

    /// The bytes written so far.
    #[must_use]
    pub fn as_written(&self) -> &[u8] {
        self.buffer.get(..self.used).unwrap_or(&[])
    }
}

impl Sink for SliceWriter<'_> {
    fn put(&mut self, bytes: &[u8], place: Place) -> Result<(), EncodeError> {
        let full = EncodeError::new(EncodeProblem::BufferTooSmall, place);
        let end = self.used.checked_add(bytes.len()).ok_or(full)?;
        let target = self.buffer.get_mut(self.used..end).ok_or(full)?;
        target.copy_from_slice(bytes);
        self.used = end;
        Ok(())
    }
}

/// Counts the bytes written without keeping them, to learn a length before writing.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Counter {
    total: usize,
}

impl Counter {
    /// A counter at zero.
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self { total: 0 }
    }

    /// The number of bytes counted.
    #[must_use]
    pub(crate) const fn total(self) -> usize {
        self.total
    }
}

impl Sink for Counter {
    fn put(&mut self, bytes: &[u8], place: Place) -> Result<(), EncodeError> {
        self.total = self.total.checked_add(bytes.len()).ok_or(EncodeError::new(EncodeProblem::TooLong, place))?;
        Ok(())
    }
}

/// Writes a `uint8`.
pub(crate) fn put_u8<S: Sink + ?Sized>(sink: &mut S, value: u8, place: Place) -> Result<(), EncodeError> {
    sink.put(&[value], place)
}

/// Passes writes through to another sink and counts their bytes: so a writer that wrote a length
/// from a first pass checks that the second pass wrote as many.
pub(crate) struct CountingSink<'s, S: Sink + ?Sized> {
    sink: &'s mut S,
    total: usize,
}

impl<'s, S: Sink + ?Sized> CountingSink<'s, S> {
    /// Counts what is written to `sink` from now on.
    pub(crate) const fn new(sink: &'s mut S) -> Self {
        Self { sink, total: 0 }
    }

    /// The bytes written so far.
    pub(crate) const fn total(&self) -> usize {
        self.total
    }
}

impl<S: Sink + ?Sized> Sink for CountingSink<'_, S> {
    fn put(&mut self, bytes: &[u8], place: Place) -> Result<(), EncodeError> {
        self.total = self.total.checked_add(bytes.len()).ok_or(EncodeError::new(EncodeProblem::TooLong, place))?;
        self.sink.put(bytes, place)
    }
}

/// Writes a `uint16`.
pub(crate) fn put_u16<S: Sink + ?Sized>(sink: &mut S, value: u16, place: Place) -> Result<(), EncodeError> {
    sink.put(&value.to_be_bytes(), place)
}

/// Writes a `uint32`.
pub(crate) fn put_u32<S: Sink + ?Sized>(sink: &mut S, value: u32, place: Place) -> Result<(), EncodeError> {
    sink.put(&value.to_be_bytes(), place)
}

/// Writes the `group_state_number` of a group state; 0 and `closure_state_number`, which names the
/// closure of a group, have no encoding there (format 6.1, 6.6).
pub(crate) fn put_state_number<S: Sink + ?Sized>(sink: &mut S, value: u32, place: Place) -> Result<(), EncodeError> {
    if !is_group_state_number(value) {
        return Err(EncodeError::new(EncodeProblem::ValueOutOfRange, place));
    }
    put_u32(sink, value, place)
}

/// Writes a byte string of a fixed length (format 2.2, item 2); a string of another length has
/// no encoding in that field.
pub(crate) fn put_fixed<S: Sink + ?Sized>(
    sink: &mut S,
    bytes: &[u8],
    length: usize,
    place: Place,
) -> Result<(), EncodeError> {
    if bytes.len() != length {
        return Err(EncodeError::new(EncodeProblem::FieldLength, place));
    }
    sink.put(bytes, place)
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Writing fields in network byte order (format 2.1) to any sink of bytes: a buffer, a counter
//! of the length, or later a hash or a signature that reads its input as a stream.

use super::error::{EncodeError, EncodeProblem, Place};
use super::numbers::{Number, is_group_state_number};

/// Where written bytes go. A writer takes a `&mut dyn Sink`, so that the library holds it once and not once
/// more for each kind of sink.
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
pub(crate) fn put_u8(sink: &mut dyn Sink, value: u8, place: Place) -> Result<(), EncodeError> {
    sink.put(&[value], place)
}

/// Passes writes through to another sink and counts their bytes: so a writer that wrote a length
/// from a first pass checks that the second pass wrote as many.
pub(crate) struct CountingSink<'s> {
    sink: &'s mut dyn Sink,
    total: usize,
}

impl<'s> CountingSink<'s> {
    /// Counts what is written to `sink` from now on.
    pub(crate) fn new(sink: &'s mut dyn Sink) -> Self {
        Self { sink, total: 0 }
    }

    /// The bytes written so far.
    pub(crate) const fn total(&self) -> usize {
        self.total
    }

    /// Checks that as many bytes were written as `counted`, the number a length field already written
    /// says: fields counted and then written must give the same bytes both times.
    ///
    /// # Errors
    ///
    /// Another number of bytes, at `place`: what was written is no message.
    pub(super) const fn check_written(&self, counted: usize, place: Place) -> Result<(), EncodeError> {
        if self.total == counted { Ok(()) } else { Err(EncodeError::new(EncodeProblem::FieldLength, place)) }
    }
}

impl Sink for CountingSink<'_> {
    fn put(&mut self, bytes: &[u8], place: Place) -> Result<(), EncodeError> {
        self.total = self.total.checked_add(bytes.len()).ok_or(EncodeError::new(EncodeProblem::TooLong, place))?;
        self.sink.put(bytes, place)
    }
}

/// Writes the length of what `elements` writes, in four bytes, and then that.
pub(super) fn write_counted(
    sink: &mut dyn Sink,
    place: Place,
    elements: &dyn Fn(&mut dyn Sink) -> Result<(), EncodeError>,
) -> Result<(), EncodeError> {
    let mut counter = Counter::new();
    elements(&mut counter)?;
    let elements_length = counter.total();
    let length = u32::try_from(elements_length).map_err(|_| EncodeError::new(EncodeProblem::TooLong, place))?;
    put_u32(sink, length, place)?;
    let mut forward = CountingSink::new(sink);
    elements(&mut forward)?;
    forward.check_written(elements_length, place)
}

/// Writes a `uint16`.
pub(crate) fn put_u16(sink: &mut dyn Sink, value: u16, place: Place) -> Result<(), EncodeError> {
    sink.put(&value.to_be_bytes(), place)
}

/// Writes a `uint32`.
pub(crate) fn put_u32(sink: &mut dyn Sink, value: u32, place: Place) -> Result<(), EncodeError> {
    sink.put(&value.to_be_bytes(), place)
}

/// Writes a number that is counted from 1.
pub(crate) fn put_number(sink: &mut dyn Sink, value: Number, place: Place) -> Result<(), EncodeError> {
    put_u32(sink, value.get(), place)
}

/// Writes the `group_state_number` of a group state; `closure_state_number`, which names the closure of a
/// group, has no encoding there (format 6.1, 6.6).
pub(crate) fn put_state_number(sink: &mut dyn Sink, value: Number, place: Place) -> Result<(), EncodeError> {
    if !is_group_state_number(value) {
        return Err(EncodeError::new(EncodeProblem::ValueOutOfRange, place));
    }
    put_number(sink, value, place)
}

/// Writes a byte string of a fixed length (format 2.2, item 2); a string of another length has
/// no encoding in that field.
pub(crate) fn put_fixed(sink: &mut dyn Sink, bytes: &[u8], length: usize, place: Place) -> Result<(), EncodeError> {
    if bytes.len() != length {
        return Err(EncodeError::new(EncodeProblem::FieldLength, place));
    }
    sink.put(bytes, place)
}

#[cfg(test)]
mod tests;

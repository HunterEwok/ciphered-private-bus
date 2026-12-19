// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Writing fields in network byte order (format 2.1) to any sink of bytes: a buffer, a counter
//! of the length, or later a hash or a signature that reads its input as a stream.

use super::error::{EncodeError, EncodeProblem, Place};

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
    pub const fn written(&self) -> usize {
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
pub struct Counter {
    total: usize,
}

impl Counter {
    /// A counter at zero.
    #[must_use]
    pub const fn new() -> Self {
        Self { total: 0 }
    }

    /// The number of bytes counted.
    #[must_use]
    pub const fn total(&self) -> usize {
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

/// Writes a `uint16`.
pub(crate) fn put_u16<S: Sink + ?Sized>(sink: &mut S, value: u16, place: Place) -> Result<(), EncodeError> {
    sink.put(&value.to_be_bytes(), place)
}

/// Writes a `uint32`.
pub(crate) fn put_u32<S: Sink + ?Sized>(sink: &mut S, value: u32, place: Place) -> Result<(), EncodeError> {
    sink.put(&value.to_be_bytes(), place)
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
mod tests {
    use super::*;

    const PLACE: Place = Place::new("Test", "field", "2.1");

    #[test]
    fn slice_writer_refuses_what_does_not_fit() {
        let mut buffer = [0_u8; 3];
        let mut writer = SliceWriter::new(&mut buffer);
        assert_eq!(put_u16(&mut writer, 0x0102, PLACE), Ok(()));
        assert_eq!(put_u16(&mut writer, 0x0304, PLACE), Err(EncodeError::new(EncodeProblem::BufferTooSmall, PLACE)));
        assert_eq!(put_u8(&mut writer, 0x03, PLACE), Ok(()));
        assert_eq!(writer.as_written(), &[1, 2, 3]);
    }

    #[test]
    fn fixed_field_takes_only_its_length() {
        let mut counter = Counter::new();
        assert_eq!(
            put_fixed(&mut counter, &[1, 2], 3, PLACE),
            Err(EncodeError::new(EncodeProblem::FieldLength, PLACE))
        );
        assert_eq!(put_fixed(&mut counter, &[1, 2, 3], 3, PLACE), Ok(()));
        assert_eq!(put_u32(&mut counter, 1, PLACE), Ok(()));
        assert_eq!(counter.total(), 7);
    }
}

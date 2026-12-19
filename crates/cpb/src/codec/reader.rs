// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Reading fields from bytes in network byte order (format 2.1), without reading past the end.

use super::error::{DecodeError, Place};

const U16_BYTES: usize = 2;
const U24_BYTES: usize = 3;
const U32_BYTES: usize = 4;
const U64_BYTES: usize = 8;

/// A cursor over the bytes of one value. Every read either takes exactly the bytes asked for or
/// fails with the place being read; nothing reads beyond the bytes it was given.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader over `bytes`.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    /// The number of bytes not yet read.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Whether every byte has been read.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Takes the bytes not yet read; the reader is then empty.
    pub fn take_rest(&mut self) -> &'a [u8] {
        let rest = self.rest;
        self.rest = &[];
        rest
    }

    /// The bytes not yet read, without taking them.
    #[must_use]
    pub const fn peek_rest(&self) -> &'a [u8] {
        self.rest
    }

    /// Takes exactly `length` bytes; a value with fewer is malformed at `place`.
    ///
    /// # Errors
    ///
    /// A malformed value at `place` if fewer than `length` bytes remain.
    pub fn bytes(&mut self, length: usize, place: Place) -> Result<&'a [u8], DecodeError> {
        let (taken, rest) = self.rest.split_at_checked(length).ok_or(DecodeError::malformed(place))?;
        self.rest = rest;
        Ok(taken)
    }

    /// Takes exactly `N` bytes as an array.
    ///
    /// # Errors
    ///
    /// A malformed value at `place` if fewer than `N` bytes remain.
    pub fn array<const N: usize>(&mut self, place: Place) -> Result<[u8; N], DecodeError> {
        let taken = self.bytes(N, place)?;
        <[u8; N]>::try_from(taken).map_err(|_| DecodeError::malformed(place))
    }

    /// Reads a `uint8`.
    ///
    /// # Errors
    ///
    /// A malformed value at `place` if no byte remains.
    pub fn u8(&mut self, place: Place) -> Result<u8, DecodeError> {
        let [value] = self.array::<1>(place)?;
        Ok(value)
    }

    /// Reads a `uint16`.
    ///
    /// # Errors
    ///
    /// A malformed value at `place` if fewer than 2 bytes remain.
    pub fn u16(&mut self, place: Place) -> Result<u16, DecodeError> {
        self.array::<U16_BYTES>(place).map(u16::from_be_bytes)
    }

    /// Reads a `uint24` into the low bits of a `u32`.
    ///
    /// # Errors
    ///
    /// A malformed value at `place` if fewer than 3 bytes remain.
    pub fn u24(&mut self, place: Place) -> Result<u32, DecodeError> {
        let [high, middle, low] = self.array::<U24_BYTES>(place)?;
        Ok(u32::from_be_bytes([0, high, middle, low]))
    }

    /// Reads a `uint32`.
    ///
    /// # Errors
    ///
    /// A malformed value at `place` if fewer than 4 bytes remain.
    pub fn u32(&mut self, place: Place) -> Result<u32, DecodeError> {
        self.array::<U32_BYTES>(place).map(u32::from_be_bytes)
    }

    /// Reads a `uint64`.
    ///
    /// # Errors
    ///
    /// A malformed value at `place` if fewer than 8 bytes remain.
    pub fn u64(&mut self, place: Place) -> Result<u64, DecodeError> {
        self.array::<U64_BYTES>(place).map(u64::from_be_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLACE: Place = Place::new("Test", "field", "2.1");

    #[test]
    fn reads_numbers_most_significant_byte_first() {
        let bytes = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18];
        let mut reader = Reader::new(&bytes);
        assert_eq!(reader.u8(PLACE), Ok(0x01));
        assert_eq!(reader.u16(PLACE), Ok(0x0203));
        assert_eq!(reader.u24(PLACE), Ok(0x0004_0506));
        assert_eq!(reader.u32(PLACE), Ok(0x0708_090A));
        assert_eq!(reader.u64(PLACE), Ok(0x0B0C_0D0E_0F10_1112));
        assert!(reader.is_empty());
    }

    #[test]
    fn short_input_is_malformed_and_consumes_nothing() {
        let bytes = [1, 2, 3];
        let mut reader = Reader::new(&bytes);
        assert_eq!(reader.u32(PLACE), Err(DecodeError::malformed(PLACE)));
        assert_eq!(reader.remaining(), 3);
        assert_eq!(reader.bytes(4, PLACE), Err(DecodeError::malformed(PLACE)));
        assert_eq!(reader.bytes(3, PLACE), Ok(&bytes[..]));
    }
}

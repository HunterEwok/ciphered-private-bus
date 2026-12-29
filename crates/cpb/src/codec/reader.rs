// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Reading fields from bytes in network byte order (format 2.1), without reading past the end.

use super::error::{DecodeError, Place};
use super::numbers::{LineIndex, Number, is_group_state_number};

const U16_BYTES: usize = 2;
#[cfg(test)]
const U24_BYTES: usize = 3;
const U32_BYTES: usize = 4;
const U64_BYTES: usize = 8;

/// A cursor over the bytes of one value. Every read either takes exactly the bytes asked for or
/// fails with the place being read; nothing reads beyond the bytes it was given.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader over `bytes`.
    #[must_use]
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    /// The number of bytes not yet read.
    #[must_use]
    pub(crate) const fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Whether every byte has been read.
    #[must_use]
    pub(crate) const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Takes the bytes not yet read; the reader is then empty.
    pub(crate) fn take_rest(&mut self) -> &'a [u8] {
        let rest = self.rest;
        self.rest = &[];
        rest
    }

    /// The bytes not yet read, without taking them.
    #[must_use]
    pub(crate) const fn peek_rest(&self) -> &'a [u8] {
        self.rest
    }

    /// Takes exactly `length` bytes; a value with fewer is malformed at `place`.
    ///
    /// # Errors
    ///
    /// A malformed value at `place` if fewer than `length` bytes remain.
    pub(crate) fn bytes(&mut self, length: usize, place: Place) -> Result<&'a [u8], DecodeError> {
        let (taken, rest) = self.rest.split_at_checked(length).ok_or(DecodeError::malformed(place))?;
        self.rest = rest;
        Ok(taken)
    }

    /// Takes exactly `N` bytes as an array.
    ///
    /// # Errors
    ///
    /// A malformed value at `place` if fewer than `N` bytes remain.
    pub(crate) fn array<const N: usize>(&mut self, place: Place) -> Result<[u8; N], DecodeError> {
        let taken = self.bytes(N, place)?;
        <[u8; N]>::try_from(taken).map_err(|_| DecodeError::malformed(place))
    }

    /// Reads a `uint8`.
    ///
    /// # Errors
    ///
    /// A malformed value at `place` if no byte remains.
    pub(crate) fn u8(&mut self, place: Place) -> Result<u8, DecodeError> {
        let [value] = self.array::<1>(place)?;
        Ok(value)
    }

    /// Reads a `uint16`.
    ///
    /// # Errors
    ///
    /// A malformed value at `place` if fewer than 2 bytes remain.
    pub(crate) fn u16(&mut self, place: Place) -> Result<u16, DecodeError> {
        self.array::<U16_BYTES>(place).map(u16::from_be_bytes)
    }

    /// Reads a `uint24` into the low bits of a `u32`.
    ///
    /// # Errors
    ///
    /// A malformed value at `place` if fewer than 3 bytes remain.
    #[cfg(test)]
    pub(crate) fn u24(&mut self, place: Place) -> Result<u32, DecodeError> {
        let [high, middle, low] = self.array::<U24_BYTES>(place)?;
        Ok(u32::from_be_bytes([0, high, middle, low]))
    }

    /// Reads a `uint32`.
    ///
    /// # Errors
    ///
    /// A malformed value at `place` if fewer than 4 bytes remain.
    pub(crate) fn u32(&mut self, place: Place) -> Result<u32, DecodeError> {
        self.array::<U32_BYTES>(place).map(u32::from_be_bytes)
    }

    /// Reads a number that is counted from 1 (format 2.4).
    ///
    /// # Errors
    ///
    /// A malformed value at `place` if fewer than 4 bytes remain or the number is 0.
    pub(crate) fn number(&mut self, place: Place) -> Result<Number, DecodeError> {
        Number::new(self.u32(place)?).ok_or(DecodeError::malformed(place))
    }

    /// Reads a line index (format 2.4).
    ///
    /// # Errors
    ///
    /// A malformed value at `place` if fewer than 2 bytes remain or no group state has such a line.
    pub(crate) fn line_index(&mut self, place: Place) -> Result<LineIndex, DecodeError> {
        LineIndex::new(self.u16(place)?).ok_or(DecodeError::malformed(place))
    }

    /// Reads the `group_state_number` of a group state: a `uint32` from
    /// `first_group_state_number`, below `closure_state_number`, which names the closure of a
    /// group and never a group state (format 6.1, 6.6).
    ///
    /// # Errors
    ///
    /// A malformed value at `place` if fewer than 4 bytes remain or the number is
    /// one no group state has.
    pub(crate) fn state_number(&mut self, place: Place) -> Result<Number, DecodeError> {
        let number = self.number(place)?;
        if !is_group_state_number(number) {
            return Err(DecodeError::malformed(place));
        }
        Ok(number)
    }

    /// Reads a `uint64`.
    ///
    /// # Errors
    ///
    /// A malformed value at `place` if fewer than 8 bytes remain.
    pub(crate) fn u64(&mut self, place: Place) -> Result<u64, DecodeError> {
        self.array::<U64_BYTES>(place).map(u64::from_be_bytes)
    }
}

#[cfg(test)]
mod tests;

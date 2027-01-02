// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The memory that the pointers of one call name, compared before the call writes anything: an
//! output that overlaps another pointer of the same call is refused with
//! `CPB_STATUS_INVALID_ARGUMENT`, and so is anything in the memory of the core of the call. Only addresses are compared; no slice is made of memory that may
//! be given twice.

/// The addresses one pointer of a call names: `length` bytes from `first`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Span {
    /// The first address.
    first: usize,
    /// How many bytes it names; 0 if none.
    pub(crate) length: usize,
}

impl Span {
    /// No memory.
    pub(crate) const NONE: Self = Self { first: 0, length: 0 };

    /// `length` bytes at `pointer`; no memory at a null pointer.
    pub(crate) fn bytes<T>(pointer: *const T, length: usize) -> Self {
        if pointer.is_null() { Self::NONE } else { Self { first: pointer.addr(), length } }
    }

    /// The one value `pointer` points to.
    pub(crate) fn value<T>(pointer: *const T) -> Self {
        Self::bytes(pointer, size_of::<T>())
    }

    /// The `count` values `pointer` points to.
    pub(crate) fn values<T>(pointer: *const T, count: usize) -> Self {
        Self::bytes(pointer, count.saturating_mul(size_of::<T>()))
    }

    /// The last address it names, at most the last one there is; none without memory.
    fn last(self) -> Option<usize> {
        Some(self.first.saturating_add(self.length.checked_sub(1)?))
    }

    /// Whether the two name a byte in common.
    pub(crate) fn overlaps(self, other: Self) -> bool {
        match (self.last(), other.last()) {
            (Some(last), Some(other_last)) => self.first <= other_last && other.first <= last,
            _ => false,
        }
    }
}

/// Whether one of `outputs` overlaps another of them or one of `others`, the pointers of the call
/// that it only reads and the memory of its core.
pub(crate) fn outputs_overlap(outputs: &[Span], others: &[Span]) -> bool {
    outputs.iter().enumerate().any(|(position, output)| {
        let later = outputs.iter().skip(position.saturating_add(1));
        others.iter().chain(later).any(|other| output.overlaps(*other))
    })
}

#[cfg(test)]
mod tests;

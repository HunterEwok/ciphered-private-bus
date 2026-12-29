// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The packet numbers of one transfer that the core remembers (goal 4; `cpb_core_limits`
//! `receive_window`).
//!
//! A window holds a threshold, at or below which every number is forgotten; above it a prefix of
//! numbers all marked; and the bits of the `width` numbers after the prefix. A number past the
//! bits slides the window: the prefix moves up so that the number is the last bit, and the
//! threshold rises with it, so that what slid out is forgotten rather than wrongly taken again.
//! A receiver marks the numbers it takes; a sender marks the numbers the application gives, to
//! say the lowest one not yet given.

use crate::codec::Number;

/// Bits of one byte of the window.
const BITS_PER_BYTE: u32 = 8;

/// What marking a number found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mark {
    /// At or below the threshold: forgotten, taken or not (`CPB_CHECK_THRESHOLD`).
    Forgotten,
    /// Marked before (`CPB_CHECK_ONCE`).
    Again,
    /// Not marked before: marked now.
    New,
}

/// The threshold and prefix of a window; its bits lie in an area of the core.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Window {
    threshold: u32,
    prefix: u32,
}

/// Bytes of the bits of a window of `width` numbers.
#[must_use]
pub(crate) fn bits_length(width: u32) -> usize {
    usize::try_from(width.div_ceil(BITS_PER_BYTE)).unwrap_or(usize::MAX)
}

/// Bit `index` of `bits`; `false` past their end.
fn bit(bits: &[u8], index: u32) -> bool {
    let byte = index.checked_div(BITS_PER_BYTE).and_then(|byte| usize::try_from(byte).ok());
    let shift = index.checked_rem(BITS_PER_BYTE).unwrap_or(0);
    byte.and_then(|byte| bits.get(byte)).and_then(|byte| byte.checked_shr(shift)).is_some_and(|byte| byte & 1 == 1)
}

/// Sets bit `index` of `bits` to `value`; nothing past their end.
fn set_bit(bits: &mut [u8], index: u32, value: bool) {
    let byte = index.checked_div(BITS_PER_BYTE).and_then(|byte| usize::try_from(byte).ok());
    let shift = index.checked_rem(BITS_PER_BYTE).unwrap_or(0);
    if let Some(byte) = byte.and_then(|byte| bits.get_mut(byte)) {
        let mask = 1_u8.checked_shl(shift).unwrap_or(0);
        if value {
            *byte |= mask;
        } else {
            *byte &= !mask;
        }
    }
}

impl Window {
    /// The threshold: the highest number forgotten.
    #[must_use]
    #[cfg(test)]
    pub(crate) const fn threshold(self) -> u32 {
        self.threshold
    }

    /// The highest number up to which every number above the threshold is marked.
    #[must_use]
    pub(crate) const fn prefix(self) -> u32 {
        self.prefix
    }

    /// The lowest number neither marked nor forgotten, as far as the window remembers.
    #[must_use]
    pub(crate) const fn lowest_unmarked(self) -> Number {
        match Number::new(self.prefix.saturating_add(1)) {
            Some(number) => number,
            None => Number::FIRST,
        }
    }

    /// Marks `number` in a window of `width` numbers whose bits are `bits`.
    pub(crate) fn mark(&mut self, bits: &mut [u8], width: u32, number: Number) -> Mark {
        let number = number.get();
        if number <= self.threshold {
            return Mark::Forgotten;
        }
        if number <= self.prefix {
            return Mark::Again;
        }
        let offset = number.saturating_sub(self.prefix).saturating_sub(1);
        if offset >= width {
            // Past the bits: what slides out is forgotten.
            self.slide(bits, width, offset.saturating_sub(width).saturating_add(1));
            self.threshold = self.prefix;
            if number <= self.prefix {
                // A window of no bits remembers no number above its threshold.
                return Mark::New;
            }
        }
        let offset = number.saturating_sub(self.prefix).saturating_sub(1);
        if bit(bits, offset) {
            return Mark::Again;
        }
        set_bit(bits, offset, true);
        self.advance(bits, width);
        Mark::New
    }

    /// Raises the threshold to `threshold` and drops what the window remembers at or below it.
    pub(crate) fn forget(&mut self, bits: &mut [u8], width: u32, threshold: u32) {
        if threshold <= self.threshold {
            return;
        }
        self.threshold = threshold;
        if threshold > self.prefix {
            self.slide(bits, width, threshold.saturating_sub(self.prefix));
        }
        self.advance(bits, width);
    }

    /// Moves the prefix up by `by` numbers, the bits with it.
    fn slide(&mut self, bits: &mut [u8], width: u32, by: u32) {
        for index in 0..width {
            let from = index.checked_add(by).filter(|from| *from < width);
            set_bit(bits, index, from.is_some_and(|from| bit(bits, from)));
        }
        self.prefix = self.prefix.saturating_add(by);
    }

    /// Moves the prefix over the marked numbers that follow it.
    fn advance(&mut self, bits: &mut [u8], width: u32) {
        let run = (0..width).take_while(|index| bit(bits, *index)).count();
        let run = u32::try_from(run).unwrap_or(width);
        if run > 0 {
            self.slide(bits, width, run);
        }
    }
}

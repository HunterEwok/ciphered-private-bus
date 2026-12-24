// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The packet numbers of a transfer that the logical device can still take.
//!
//! The logical device remembers a window of packet numbers (`cpb_core_limits.receive_window`). When a
//! packet arrives past its end, the window moves up to it, and the numbers that leave it are
//! forgotten, whether they were taken or not. Once nothing is left to take, the transfer gives its
//! place up, and no event says so. The protocols therefore follow the window: the last number up to
//! which every packet was taken or forgotten, and a bit for each number of the window above it.

/// Bits of one byte of a window.
const BITS_PER_BYTE: u32 = 8;

/// Bytes of the bits of a window of `width` packet numbers.
pub(crate) fn window_length(width: u32) -> Option<usize> {
    usize::try_from(width.div_ceil(BITS_PER_BYTE)).ok()
}

/// The window of one transfer.
#[derive(Debug)]
pub(crate) struct Window<'t> {
    /// Every number up to it was taken or forgotten.
    pub(crate) passed: u32,
    /// Bit `n % width` stands for the number `n` of the `width` numbers above `passed`.
    pub(crate) bits: &'t mut [u8],
    pub(crate) width: u32,
}

impl Window<'_> {
    /// The byte of `number` and its bit there; `None` in a window of no numbers.
    fn bit(&mut self, number: u32) -> Option<(&mut u8, u8)> {
        let index = number.checked_rem(self.width)?;
        let byte = usize::try_from(index.checked_div(BITS_PER_BYTE)?).ok()?;
        let mask = 1_u8.checked_shl(index.checked_rem(BITS_PER_BYTE)?)?;
        Some((self.bits.get_mut(byte)?, mask))
    }

    /// Clears the bit of `number` and gives what it was.
    fn clear(&mut self, number: u32) -> bool {
        self.bit(number).is_some_and(|(byte, mask)| {
            let was_set = *byte & mask != 0;
            *byte &= !mask;
            was_set
        })
    }

    /// The packet `number` was taken.
    pub(crate) fn take(&mut self, number: u32) {
        let forgotten = number.saturating_sub(self.width);
        if forgotten > self.passed {
            if forgotten.saturating_sub(self.passed) >= self.width {
                self.bits.fill(0);
            } else {
                for left in self.passed.saturating_add(1)..=forgotten {
                    self.clear(left);
                }
            }
            self.passed = forgotten;
        }
        if number > self.passed
            && let Some((byte, mask)) = self.bit(number)
        {
            *byte |= mask;
        }
        while let Some(next) = self.passed.checked_add(1)
            && self.clear(next)
        {
            self.passed = next;
        }
    }
}

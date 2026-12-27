// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The one source of choices of a run: xoshiro256** seeded through `SplitMix64`, as their authors
//! give them (Blackman and Vigna, "Scrambled Linear Pseudorandom Number Generators", ACM TOMS 47,
//! 2021; <https://prng.di.unimi.it/xoshiro256starstar.c> and `splitmix64.c`). It is not a
//! cryptographic generator and needs not be: it chooses schedules, faults and the random bytes the
//! simulator gives the cores, so that one seed repeats a run.

/// The increment of `SplitMix64`.
const SPLITMIX_INCREMENT: u64 = 0x9E37_79B9_7F4A_7C15;
const SPLITMIX_MULTIPLIER_FIRST: u64 = 0xBF58_476D_1CE4_E5B9;
const SPLITMIX_MULTIPLIER_SECOND: u64 = 0x94D0_49BB_1331_11EB;
const SPLITMIX_SHIFT_FIRST: u32 = 30;
const SPLITMIX_SHIFT_SECOND: u32 = 27;
const SPLITMIX_SHIFT_THIRD: u32 = 31;
/// The constants of the output function and the state update of xoshiro256**.
const STAR_MULTIPLIER: u64 = 5;
const STAR_ROTATION: u32 = 7;
const STAR_STAR_MULTIPLIER: u64 = 9;
const STATE_SHIFT: u32 = 17;
const STATE_ROTATION: u32 = 45;
const STATE_WORDS: usize = 4;
const BYTES_PER_WORD: usize = 8;

/// Where the choices of a run come from: a generator, or something that wrote them down.
pub trait Choices {
    /// A number below `bound`, which is above 0.
    fn below(&mut self, bound: u64) -> u64;

    /// True `numerator` times in `denominator`.
    fn chance(&mut self, numerator: u64, denominator: u64) -> bool;
}

impl Choices for Random {
    fn below(&mut self, bound: u64) -> u64 {
        Self::below(self, bound)
    }

    fn chance(&mut self, numerator: u64, denominator: u64) -> bool {
        Self::chance(self, numerator, denominator)
    }
}

/// A generator of choices; the same seed gives the same sequence on every machine.
#[derive(Clone, Debug)]
pub struct Random {
    state: [u64; STATE_WORDS],
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(SPLITMIX_INCREMENT);
    let mut value = *state;
    value = (value ^ (value >> SPLITMIX_SHIFT_FIRST)).wrapping_mul(SPLITMIX_MULTIPLIER_FIRST);
    value = (value ^ (value >> SPLITMIX_SHIFT_SECOND)).wrapping_mul(SPLITMIX_MULTIPLIER_SECOND);
    value ^ (value >> SPLITMIX_SHIFT_THIRD)
}

impl Random {
    /// A generator for `seed`.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        let mut expander = seed;
        let state = core::array::from_fn(|_| splitmix64(&mut expander));
        Self { state }
    }

    /// The next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        let [first, second, third, fourth] = &mut self.state;
        let result = second.wrapping_mul(STAR_MULTIPLIER).rotate_left(STAR_ROTATION).wrapping_mul(STAR_STAR_MULTIPLIER);
        let shifted = *second << STATE_SHIFT;
        *third ^= *first;
        *fourth ^= *second;
        *second ^= *third;
        *first ^= *fourth;
        *third ^= shifted;
        *fourth = fourth.rotate_left(STATE_ROTATION);
        result
    }

    /// A number below `bound`, which is above 0; the small bias of a remainder does not matter for
    /// choosing schedules.
    pub fn below(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound.max(1)
    }

    /// True with probability `numerator / denominator`.
    pub fn chance(&mut self, numerator: u64, denominator: u64) -> bool {
        self.below(denominator) < numerator
    }

    /// `length` random bytes.
    pub fn bytes(&mut self, length: usize) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(length.saturating_add(BYTES_PER_WORD));
        while bytes.len() < length {
            bytes.extend_from_slice(&self.next_u64().to_le_bytes());
        }
        bytes.truncate(length);
        bytes
    }

    /// A generator for a part of the run, apart from this one, so that adding choices in one part
    /// does not change the choices of another.
    #[must_use]
    pub fn split(&mut self) -> Self {
        Self::new(self.next_u64())
    }
}

#[cfg(test)]
mod tests {
    use super::Random;

    #[test]
    fn same_seed_same_sequence() {
        let mut first = Random::new(1);
        let mut second = Random::new(1);
        let from_first: Vec<u64> = (0..8).map(|_| first.next_u64()).collect();
        let from_second: Vec<u64> = (0..8).map(|_| second.next_u64()).collect();
        assert_eq!(from_first, from_second);
        assert_ne!(Random::new(2).next_u64(), from_first.first().copied().unwrap_or_default());
    }

    #[test]
    fn splitmix_matches_its_reference() {
        // splitmix64.c with x = 0 gives 0xE220A8397B1DCDAF first (Vigna's reference code).
        let mut state = 0;
        assert_eq!(super::splitmix64(&mut state), 0xE220_A839_7B1D_CDAF);
    }

    #[test]
    fn bytes_have_the_length_asked() {
        let mut random = Random::new(3);
        for length in [0, 1, 7, 8, 9, 48] {
            assert_eq!(random.bytes(length).len(), length);
        }
    }
}

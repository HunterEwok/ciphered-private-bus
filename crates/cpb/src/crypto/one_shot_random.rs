// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A source of random bytes that gives the bytes the core drew, once, for an algorithm whose crate
//! takes its randomness only from a generator: `rnd` of a hedged ML-DSA signature (FIPS 204,
//! Algorithm 2). Every random value of the bus comes from the generator of the core (`api.md`
//! 2.5); this type hands one of them over and nothing more.

use core::fmt;

use rand_core::{TryCryptoRng, TryRng};

/// The bytes ran out, or were asked for in another length than they have.
#[derive(Debug)]
pub(super) struct NotTheDrawnLength;

impl fmt::Display for NotTheDrawnLength {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the drawn bytes were asked for in another length or twice")
    }
}

impl core::error::Error for NotTheDrawnLength {}

/// Gives `bytes` to the first request of exactly their length, and refuses every other request.
pub(super) struct OneShotRandom<'a> {
    bytes: Option<&'a [u8]>,
}

impl<'a> OneShotRandom<'a> {
    /// A source that gives `bytes` once.
    pub(super) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes: Some(bytes) }
    }
}

impl TryRng for OneShotRandom<'_> {
    type Error = NotTheDrawnLength;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Err(NotTheDrawnLength)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Err(NotTheDrawnLength)
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Self::Error> {
        match self.bytes.take() {
            Some(bytes) if bytes.len() == destination.len() => {
                destination.copy_from_slice(bytes);
                Ok(())
            }
            _ => Err(NotTheDrawnLength),
        }
    }
}

impl TryCryptoRng for OneShotRandom<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bytes the core drew.
    const DRAWN: [u8; 3] = [0xA1, 0xB2, 0xC3];

    #[test]
    fn gives_its_bytes_once_and_only_in_their_length() {
        let drawn = DRAWN;
        let mut source = OneShotRandom::new(&drawn);
        let mut out = [0; DRAWN.len()];
        assert!(source.try_fill_bytes(&mut out).is_ok());
        assert_eq!(out, drawn);
        assert!(source.try_fill_bytes(&mut out).is_err());
        let mut shorter = [0; DRAWN.len() - 1];
        assert!(OneShotRandom::new(&drawn).try_fill_bytes(&mut shorter).is_err());
        assert!(OneShotRandom::new(&drawn).try_next_u32().is_err());
        assert!(OneShotRandom::new(&drawn).try_next_u64().is_err());
    }
}

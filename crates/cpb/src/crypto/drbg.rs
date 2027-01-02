// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! `HMAC_DRBG` with SHA-256 (NIST SP 800-90A Rev. 1, Section 10.1.2), the generator of every key
//! and random value of the core in every cipher suite (`api.md` 2.5).
//!
//! The generator keeps its working state `(V, Key, reseed_counter)` and nothing else; the
//! security strength is 256 bits (SP 800-90A, Table 2). Prediction resistance is not offered:
//! the core has no entropy source of its own to call (`api.md` 2.5), so the inputs of the
//! application arrive as additional input or as a reseed.

use hmac::digest::FixedOutput;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::CryptoError;

/// `outlen`: bytes of the output of SHA-256, the length of `V` and `Key`.
pub const OUTPUT_LENGTH: usize = 32;

/// `max_number_of_bits_per_request`, 2^19 bits, in bytes (SP 800-90A, Table 2).
pub const MAX_BYTES_PER_REQUEST: usize = 1 << 16;

/// `reseed_interval`, 2^48 requests (SP 800-90A, Table 2).
pub const RESEED_INTERVAL: u64 = 1 << 48;

/// The byte that separates `V` from the provided data in the first half of the update.
const FIRST_UPDATE: u8 = 0x00;
/// The byte of the second half of the update.
const SECOND_UPDATE: u8 = 0x01;
/// The initial value of every byte of `Key` (SP 800-90A, Section 10.1.2.3, step 3).
const INITIAL_KEY_BYTE: u8 = 0x00;
/// The initial value of every byte of `V` (Section 10.1.2.3, step 4).
const INITIAL_VALUE_BYTE: u8 = 0x01;
/// `reseed_counter` after instantiation and after a reseed.
const FIRST_REQUEST: u64 = 1;

type HmacSha256 = Hmac<Sha256>;

/// The working state of an `HMAC_DRBG` instantiation. It is a secret: it has no `Copy` and no
/// `Clone`, its `Debug` shows only its name, and it is erased when dropped.
pub struct HmacDrbg {
    value: [u8; OUTPUT_LENGTH],
    key: [u8; OUTPUT_LENGTH],
    reseed_counter: u64,
}

impl core::fmt::Debug for HmacDrbg {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("HmacDrbg")
    }
}

impl Drop for HmacDrbg {
    fn drop(&mut self) {
        self.value.zeroize();
        self.key.zeroize();
        self.reseed_counter.zeroize();
    }
}

impl ZeroizeOnDrop for HmacDrbg {}

/// Bytes of a block of SHA-256, the length of an HMAC key after padding (RFC 2104, Section 2).
const BLOCK_LENGTH: usize = 64;

/// An HMAC-SHA256 keyed with `key`, padded with zeros to a block as RFC 2104, Section 2, does.
fn keyed(key: &[u8; OUTPUT_LENGTH]) -> HmacSha256 {
    let mut block = Zeroizing::new([0; BLOCK_LENGTH]);
    if let Some(start) = block.get_mut(..OUTPUT_LENGTH) {
        start.copy_from_slice(key);
    }
    <HmacSha256 as KeyInit>::new(&(*block).into())
}

/// `HMAC(key, parts...)` into `out`.
fn hmac_into(key: &[u8; OUTPUT_LENGTH], parts: &[&[u8]], out: &mut [u8; OUTPUT_LENGTH]) {
    let mut mac = keyed(key);
    for part in parts {
        mac.update(part);
    }
    FixedOutput::finalize_into(mac, out.into());
}

impl HmacDrbg {
    /// `HMAC_DRBG_Instantiate_algorithm(entropy_input, nonce, personalization_string)`
    /// (Section 10.1.2.3). The seed material is the concatenation of the three.
    #[must_use]
    pub fn instantiate(entropy_input: &[u8], nonce: &[u8], personalization: &[u8]) -> Self {
        let mut drbg = Self::UNSEEDED;
        drbg.update(&[entropy_input, nonce, personalization]);
        drbg
    }

    /// The working state that the seed material is taken into (Section 10.1.2.3, steps 3 to 5).
    const UNSEEDED: Self = Self {
        value: [INITIAL_VALUE_BYTE; OUTPUT_LENGTH],
        key: [INITIAL_KEY_BYTE; OUTPUT_LENGTH],
        reseed_counter: FIRST_REQUEST,
    };

    /// As [`Self::instantiate`], in the place where the generator stays: a value that is returned
    /// leaves a copy of itself where it was made.
    pub(crate) fn instantiate_in<'p>(
        place: &'p mut Option<Self>,
        entropy_input: &[u8],
        nonce: &[u8],
        personalization: &[u8],
    ) -> &'p mut Self {
        let drbg = place.insert(Self::UNSEEDED);
        drbg.update(&[entropy_input, nonce, personalization]);
        drbg
    }

    /// Writes this working state into `place`, from one place to the other.
    pub(crate) fn copy_into<'p>(&self, place: &'p mut Option<Self>) -> &'p mut Self {
        let copy = place.insert(Self::UNSEEDED);
        copy.value.copy_from_slice(&self.value);
        copy.key.copy_from_slice(&self.key);
        copy.reseed_counter = self.reseed_counter;
        copy
    }

    /// `HMAC_DRBG_Reseed_algorithm(entropy_input, additional_input)` (Section 10.1.2.4).
    pub fn reseed(&mut self, entropy_input: &[u8], additional_input: &[u8]) {
        self.update(&[entropy_input, additional_input]);
        self.reseed_counter = FIRST_REQUEST;
    }

    /// `HMAC_DRBG_Generate_algorithm(requested_number_of_bits, additional_input)`
    /// (Section 10.1.2.5): fills `out`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if `out` is longer than [`MAX_BYTES_PER_REQUEST`],
    /// [`CryptoError::ReseedRequired`] once [`RESEED_INTERVAL`] requests have been served.
    pub fn generate(&mut self, out: &mut [u8], additional_input: &[u8]) -> Result<(), CryptoError> {
        if out.len() > MAX_BYTES_PER_REQUEST {
            return Err(CryptoError::Length);
        }
        if self.reseed_counter > RESEED_INTERVAL {
            return Err(CryptoError::ReseedRequired);
        }
        if !additional_input.is_empty() {
            self.update(&[additional_input]);
        }
        for chunk in out.chunks_mut(OUTPUT_LENGTH) {
            let previous = Zeroizing::new(self.value);
            hmac_into(&self.key, &[&*previous], &mut self.value);
            let length = chunk.len();
            if let Some(source) = self.value.get(..length) {
                chunk.copy_from_slice(source);
            }
        }
        self.update(&[additional_input]);
        self.reseed_counter = self.reseed_counter.saturating_add(1);
        Ok(())
    }

    /// `HMAC_DRBG_Update(provided_data, Key, V)` (Section 10.1.2.2); the provided data is the
    /// concatenation of `parts`, and is Null when every part is empty.
    fn update(&mut self, parts: &[&[u8]]) {
        let provided = parts.iter().any(|part| !part.is_empty());
        self.update_half(FIRST_UPDATE, parts);
        if provided {
            self.update_half(SECOND_UPDATE, parts);
        }
    }

    fn update_half(&mut self, separator: u8, parts: &[&[u8]]) {
        #[cfg(test)]
        crate::stack::unit_watch::work_with_secret();
        let value = Zeroizing::new(self.value);
        let mut mac = keyed(&self.key);
        mac.update(&*value);
        mac.update(&[separator]);
        for part in parts {
            mac.update(part);
        }
        FixedOutput::finalize_into(mac, (&mut self.key).into());
        hmac_into(&self.key, &[&*value], &mut self.value);
    }

    /// The working state, for the record that keeps it from one startup to the next
    /// (`api.md` 2.5): `V` then `Key`, and the reseed counter.
    #[must_use]
    pub const fn state(&self) -> (&[u8; OUTPUT_LENGTH], &[u8; OUTPUT_LENGTH], u64) {
        (&self.value, &self.key, self.reseed_counter)
    }

    /// The generator whose working state was kept by [`Self::state`].
    #[must_use]
    pub const fn from_state(value: [u8; OUTPUT_LENGTH], key: [u8; OUTPUT_LENGTH], reseed_counter: u64) -> Self {
        Self { value, key, reseed_counter }
    }
}

#[cfg(test)]
mod tests;

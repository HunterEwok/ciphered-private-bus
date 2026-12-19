// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! `HMAC_DRBG` with SHA-256 (NIST SP 800-90A Rev. 1, Section 10.1.2), the generator of every key
//! and random value of the core in every cipher suite (`api.md` 2.5).
//!
//! The generator keeps its working state `(V, Key, reseed_counter)` and nothing else; the
//! security strength is 256 bits (SP 800-90A, Table 2). Prediction resistance is not offered:
//! the core has no entropy source of its own to call (`api.md` 2.5), so the inputs of the
//! application arrive as additional input or as a reseed.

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
    out.copy_from_slice(&mac.finalize().into_bytes());
}

impl HmacDrbg {
    /// `HMAC_DRBG_Instantiate_algorithm(entropy_input, nonce, personalization_string)`
    /// (Section 10.1.2.3). The seed material is the concatenation of the three.
    #[must_use]
    pub fn instantiate(entropy_input: &[u8], nonce: &[u8], personalization: &[u8]) -> Self {
        let mut drbg = Self {
            value: [INITIAL_VALUE_BYTE; OUTPUT_LENGTH],
            key: [INITIAL_KEY_BYTE; OUTPUT_LENGTH],
            reseed_counter: FIRST_REQUEST,
        };
        drbg.update(&[entropy_input, nonce, personalization]);
        drbg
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
            let previous = self.value;
            hmac_into(&self.key, &[&previous], &mut self.value);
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
        let value = self.value;
        let mut mac = keyed(&self.key);
        mac.update(&value);
        mac.update(&[separator]);
        for part in parts {
            mac.update(part);
        }
        self.key.copy_from_slice(&mac.finalize().into_bytes());
        hmac_into(&self.key, &[&value], &mut self.value);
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
mod tests {
    use super::*;

    /// Bytes of the nonce in the tests of the limits.
    const NONCE_LENGTH: usize = 16;

    /// The tests of the published CAVP files (`crates/cpb/testdata/sources.txt`).
    #[cfg(cpb_published_vectors)]
    mod published {
        use super::super::super::unit_support::{hex, published};
        use super::*;

        /// One test of the CAVP file: the fields of a `COUNT` block.
        #[derive(Default)]
        struct Case {
            entropy: Vec<u8>,
            nonce: Vec<u8>,
            personalization: Vec<u8>,
            reseed_entropy: Vec<u8>,
            reseed_additional: Vec<u8>,
            additional: Vec<Vec<u8>>,
            returned: Vec<u8>,
        }

        /// Tests in each CAVP file: 15 groups of 16 for SHA-256 (CAVP DRBGVS, Section 6.2).
        const CAVP_TESTS: usize = 240;

        /// The header of the sections of SHA-256 in a CAVP file.
        const SHA_256_SECTION: &str = "[SHA-256]";
        /// The start of the header of a section of any hash.
        const HASH_SECTION: &str = "[SHA-";

        /// Reads the `[SHA-256]` sections of a CAVP `HMAC_DRBG.rsp` file.
        fn cases(file: &str) -> Vec<Case> {
            let mut cases = Vec::new();
            let mut case: Option<Case> = None;
            let mut in_sha_256 = false;
            for line in file.lines() {
                let line = line.trim_end();
                if line.starts_with(HASH_SECTION) {
                    cases.extend(case.take());
                    in_sha_256 = line == SHA_256_SECTION;
                    continue;
                }
                if !in_sha_256 {
                    continue;
                }
                let Some((name, value)) =
                    line.split_once(" = ").or_else(|| line.strip_suffix(" =").map(|name| (name, "")))
                else {
                    continue;
                };
                match name {
                    "COUNT" => {
                        if let Some(done) = case.take() {
                            cases.push(done);
                        }
                        case = Some(Case::default());
                    }
                    "EntropyInput" => case.as_mut().unwrap().entropy = hex(value),
                    "Nonce" => case.as_mut().unwrap().nonce = hex(value),
                    "PersonalizationString" => case.as_mut().unwrap().personalization = hex(value),
                    "EntropyInputReseed" => case.as_mut().unwrap().reseed_entropy = hex(value),
                    "AdditionalInputReseed" => case.as_mut().unwrap().reseed_additional = hex(value),
                    "AdditionalInput" => case.as_mut().unwrap().additional.push(hex(value)),
                    "ReturnedBits" => case.as_mut().unwrap().returned = hex(value),
                    _ => {}
                }
            }
            cases.extend(case);
            cases
        }

        /// Runs the CAVP procedure: instantiate, reseed if the file has one, generate twice and
        /// compare the second output (CAVP DRBGVS, Section 6.2).
        fn run(file: &str, reseeds: bool) -> usize {
            let cases = cases(file);
            for (number, case) in cases.iter().enumerate() {
                let mut drbg = HmacDrbg::instantiate(&case.entropy, &case.nonce, &case.personalization);
                if reseeds {
                    drbg.reseed(&case.reseed_entropy, &case.reseed_additional);
                }
                let mut out = vec![0; case.returned.len()];
                drbg.generate(&mut out, &case.additional[0]).unwrap();
                drbg.generate(&mut out, &case.additional[1]).unwrap();
                assert_eq!(out, case.returned, "case {number}");
            }
            cases.len()
        }

        #[test]
        fn cavp_vectors_without_reseed() {
            let count = run(&published("hmac_drbg_no_reseed.rsp"), false);
            assert_eq!(count, CAVP_TESTS);
        }

        #[test]
        fn cavp_vectors_with_reseed() {
            let count = run(&published("hmac_drbg_pr_false.rsp"), true);
            assert_eq!(count, CAVP_TESTS);
        }
    }

    #[test]
    fn requests_and_reseeds_at_their_limits() {
        let mut drbg = HmacDrbg::instantiate(&[1; OUTPUT_LENGTH], &[2; NONCE_LENGTH], &[]);
        let mut largest = vec![0; MAX_BYTES_PER_REQUEST];
        assert_eq!(drbg.generate(&mut largest, &[]), Ok(()));
        let mut too_long = vec![0; MAX_BYTES_PER_REQUEST.checked_add(1).unwrap()];
        assert_eq!(drbg.generate(&mut too_long, &[]), Err(CryptoError::Length));
        let (value, key, _) = drbg.state();
        let mut at_interval = HmacDrbg::from_state(*value, *key, RESEED_INTERVAL);
        assert_eq!(at_interval.generate(&mut [0; 1], &[]), Ok(()));
        assert_eq!(at_interval.generate(&mut [0; 1], &[]), Err(CryptoError::ReseedRequired));
        at_interval.reseed(&[3; OUTPUT_LENGTH], &[]);
        assert_eq!(at_interval.generate(&mut [0; 1], &[]), Ok(()));
    }

    #[test]
    fn debug_shows_no_state() {
        let drbg = HmacDrbg::instantiate(&[0xAB; OUTPUT_LENGTH], &[0xCD; NONCE_LENGTH], &[]);
        assert_eq!(format!("{drbg:?}"), "HmacDrbg");
    }
}

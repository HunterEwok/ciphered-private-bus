// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! HPKE in its base mode (RFC 9180, Sections 5.1 and 5.1.1) with its secret export
//! (Section 5.3), over the provider of a cipher suite and its identifiers (format 11.2), and the
//! labeled extraction and expansion that the KEMs of the suites share (Section 4).
//!
//! The exchange with the group owner's tool seals one message under each context (format 11.2);
//! the context still counts its sequence number as Section 5.2 asks, so that the vectors of
//! RFC 9180 with several messages check it.

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{CryptoError, HpkeIds, SuiteCrypto};
use crate::codec::CipherSuite;

/// `"HPKE-v1"`, the prefix of every labeled input (RFC 9180, Section 4).
const VERSION_LABEL: &[u8] = b"HPKE-v1";
/// The start of the suite identifier of a KEM (RFC 9180, Section 4.1).
const KEM_PREFIX: &[u8] = b"KEM";
/// The start of the suite identifier of HPKE (RFC 9180, Section 5.1).
const HPKE_PREFIX: &[u8] = b"HPKE";
/// `mode_base` (RFC 9180, Section 5).
const MODE_BASE: u8 = 0x00;

/// Bytes of `I2OSP(L, 2)` in a labeled expansion.
const LENGTH_BYTES: usize = 2;
/// Bytes of an identifier of RFC 9180.
const ID_BYTES: usize = 2;
/// Bytes of the suite identifier of a KEM: `"KEM"` and `kem_id`.
pub const KEM_SUITE_ID_LENGTH: usize = 5;
/// Bytes of the suite identifier of HPKE: `"HPKE"` and three identifiers.
pub const HPKE_SUITE_ID_LENGTH: usize = 10;

/// The longest hash of a suite, Nh of SHA-384 (format 4.2).
pub const MAX_HASH_LENGTH: usize = 48;
/// The longest AEAD key of a suite, Nk (format 4.2).
pub const MAX_KEY_LENGTH: usize = 32;
/// The longest AEAD nonce of a suite, Nn (format 4.2).
pub const MAX_NONCE_LENGTH: usize = 16;

/// Bytes of a sequence number of a context.
const SEQUENCE_BYTES: usize = 8;

/// The suite identifier of a KEM, `concat("KEM", I2OSP(kem_id, 2))` (RFC 9180, Section 4.1).
#[must_use]
pub fn kem_suite_id(kem: u16) -> [u8; KEM_SUITE_ID_LENGTH] {
    let mut id = [0; KEM_SUITE_ID_LENGTH];
    let (prefix, value) = id.split_at_mut(KEM_PREFIX.len());
    prefix.copy_from_slice(KEM_PREFIX);
    value.copy_from_slice(&kem.to_be_bytes());
    id
}

/// The suite identifier of HPKE, `concat("HPKE", I2OSP(kem_id, 2), I2OSP(kdf_id, 2),
/// I2OSP(aead_id, 2))` (RFC 9180, Section 5.1).
#[must_use]
pub fn hpke_suite_id(ids: HpkeIds) -> [u8; HPKE_SUITE_ID_LENGTH] {
    let mut id = [0; HPKE_SUITE_ID_LENGTH];
    let (prefix, rest) = id.split_at_mut(HPKE_PREFIX.len());
    prefix.copy_from_slice(HPKE_PREFIX);
    for (slot, value) in rest.chunks_exact_mut(ID_BYTES).zip([ids.kem, ids.kdf, ids.aead]) {
        slot.copy_from_slice(&value.to_be_bytes());
    }
    id
}

/// `LabeledExtract(salt, label, ikm)` (RFC 9180, Section 4), the input keying material given in
/// parts.
///
/// # Errors
///
/// As [`SuiteCrypto::hkdf_extract`].
pub fn labeled_extract(
    crypto: &dyn SuiteCrypto,
    suite_id: &[u8],
    salt: &[u8],
    label: &[u8],
    ikm: &[&[u8]],
    prk: &mut [u8],
) -> Result<(), CryptoError> {
    match ikm {
        [] => crypto.hkdf_extract(salt, &[VERSION_LABEL, suite_id, label], prk),
        [only] => crypto.hkdf_extract(salt, &[VERSION_LABEL, suite_id, label, only], prk),
        [first, second] => crypto.hkdf_extract(salt, &[VERSION_LABEL, suite_id, label, first, second], prk),
        _ => Err(CryptoError::Length),
    }
}

/// `LabeledExpand(prk, label, info, L)` (RFC 9180, Section 4), L being the length of `out`.
///
/// # Errors
///
/// [`CryptoError::OutputTooLong`] if L does not fit two bytes, otherwise as
/// [`SuiteCrypto::hkdf_expand`].
pub fn labeled_expand(
    crypto: &dyn SuiteCrypto,
    suite_id: &[u8],
    prk: &[u8],
    label: &[u8],
    info: &[&[u8]],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let length: [u8; LENGTH_BYTES] = u16::try_from(out.len()).map_err(|_| CryptoError::OutputTooLong)?.to_be_bytes();
    match info {
        [] => crypto.hkdf_expand(prk, &[&length, VERSION_LABEL, suite_id, label], out),
        [only] => crypto.hkdf_expand(prk, &[&length, VERSION_LABEL, suite_id, label, only], out),
        [first, second] => crypto.hkdf_expand(prk, &[&length, VERSION_LABEL, suite_id, label, first, second], out),
        _ => Err(CryptoError::Length),
    }
}

/// The keys of one HPKE context in the base mode (RFC 9180, Section 5.1). It is a secret: no
/// `Copy`, no `Clone`, a `Debug` that shows only its name, erased when dropped.
pub struct HpkeContext {
    suite: CipherSuite,
    key: [u8; MAX_KEY_LENGTH],
    base_nonce: [u8; MAX_NONCE_LENGTH],
    exporter_secret: [u8; MAX_HASH_LENGTH],
    sequence: u64,
}

impl core::fmt::Debug for HpkeContext {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("HpkeContext")
    }
}

impl Drop for HpkeContext {
    fn drop(&mut self) {
        self.key.zeroize();
        self.base_nonce.zeroize();
        self.exporter_secret.zeroize();
        self.sequence.zeroize();
    }
}

impl ZeroizeOnDrop for HpkeContext {}

/// The first `length` bytes of `bytes`.
fn first<const N: usize>(bytes: &[u8; N], length: usize) -> Result<&[u8], CryptoError> {
    bytes.get(..length).ok_or(CryptoError::Length)
}

/// The first `length` bytes of `bytes`, to write.
fn first_mut<const N: usize>(bytes: &mut [u8; N], length: usize) -> Result<&mut [u8], CryptoError> {
    bytes.get_mut(..length).ok_or(CryptoError::Length)
}

impl HpkeContext {
    /// `KeySchedule(mode_base, shared_secret, info, "", "")` (RFC 9180, Section 5.1).
    fn key_schedule(crypto: &dyn SuiteCrypto, shared_secret: &[u8], info: &[u8]) -> Result<Self, CryptoError> {
        let lengths = crypto.suite().lengths();
        let suite_id = hpke_suite_id(crypto.hpke_ids());
        let hash = lengths.hash;
        let mut psk_id_hash = [0; MAX_HASH_LENGTH];
        let mut info_hash = [0; MAX_HASH_LENGTH];
        labeled_extract(crypto, &suite_id, &[], b"psk_id_hash", &[], first_mut(&mut psk_id_hash, hash)?)?;
        labeled_extract(crypto, &suite_id, &[], b"info_hash", &[info], first_mut(&mut info_hash, hash)?)?;
        let mode = [MODE_BASE];
        let psk_id_hash = first(&psk_id_hash, hash)?;
        let info_hash = first(&info_hash, hash)?;
        let mut secret = [0; MAX_HASH_LENGTH];
        let secret_length = hash;
        labeled_extract(crypto, &suite_id, shared_secret, b"secret", &[], first_mut(&mut secret, secret_length)?)?;
        let mut context = Self {
            suite: crypto.suite(),
            key: [0; MAX_KEY_LENGTH],
            base_nonce: [0; MAX_NONCE_LENGTH],
            exporter_secret: [0; MAX_HASH_LENGTH],
            sequence: 0,
        };
        let result = (|| {
            let secret = first(&secret, secret_length)?;
            let schedule = |label: &[u8], out: &mut [u8]| {
                // key_schedule_context = concat(mode, psk_id_hash, info_hash)
                crypto.hkdf_expand(
                    secret,
                    &[
                        &u16::try_from(out.len()).map_err(|_| CryptoError::OutputTooLong)?.to_be_bytes(),
                        VERSION_LABEL,
                        &suite_id,
                        label,
                        &mode,
                        psk_id_hash,
                        info_hash,
                    ],
                    out,
                )
            };
            schedule(b"key", first_mut(&mut context.key, lengths.aead_key)?)?;
            schedule(b"base_nonce", first_mut(&mut context.base_nonce, lengths.aead_nonce)?)?;
            schedule(b"exp", first_mut(&mut context.exporter_secret, hash)?)
        })();
        secret.zeroize();
        result.map(|()| context)
    }

    /// `SetupBaseS(pkR, info)` with the ephemeral key pair derived from `ikm` (RFC 9180,
    /// Section 5.1.1): writes the encapsulation into `enc`.
    ///
    /// # Errors
    ///
    /// As [`SuiteCrypto::kem_encap`].
    pub fn setup_base_sender(
        crypto: &dyn SuiteCrypto,
        recipient_public: &[u8],
        info: &[u8],
        ikm: &[u8],
        enc: &mut [u8],
    ) -> Result<Self, CryptoError> {
        let shared_length = crypto.suite().lengths().shared_secret;
        let mut shared = [0; MAX_HASH_LENGTH];
        let result = crypto
            .kem_encap(recipient_public, ikm, first_mut(&mut shared, shared_length)?, enc)
            .and_then(|()| Self::key_schedule(crypto, first(&shared, shared_length)?, info));
        shared.zeroize();
        result
    }

    /// `SetupBaseR(enc, skR, info)` (RFC 9180, Section 5.1.1), `recipient_public` being the
    /// public key of `recipient_private`.
    ///
    /// # Errors
    ///
    /// As [`SuiteCrypto::kem_decap`].
    pub fn setup_base_receiver(
        crypto: &dyn SuiteCrypto,
        enc: &[u8],
        recipient_private: &[u8],
        recipient_public: &[u8],
        info: &[u8],
    ) -> Result<Self, CryptoError> {
        let shared_length = crypto.suite().lengths().shared_secret;
        let mut shared = [0; MAX_HASH_LENGTH];
        let result = crypto
            .kem_decap(enc, recipient_private, recipient_public, first_mut(&mut shared, shared_length)?)
            .and_then(|()| Self::key_schedule(crypto, first(&shared, shared_length)?, info));
        shared.zeroize();
        result
    }

    /// `ComputeNonce(seq)`: the base nonce XOR the sequence number (RFC 9180, Section 5.2).
    fn nonce(&self) -> Result<[u8; MAX_NONCE_LENGTH], CryptoError> {
        let length = self.suite.lengths().aead_nonce;
        let mut nonce = self.base_nonce;
        let start = length.checked_sub(SEQUENCE_BYTES).ok_or(CryptoError::Length)?;
        let tail = nonce.get_mut(start..length).ok_or(CryptoError::Length)?;
        for (byte, sequence) in tail.iter_mut().zip(self.sequence.to_be_bytes()) {
            *byte ^= sequence;
        }
        Ok(nonce)
    }

    /// `IncrementSeq()`: refuses to wrap (RFC 9180, Section 5.2).
    fn next(&mut self) -> Result<(), CryptoError> {
        self.sequence = self.sequence.checked_add(1).ok_or(CryptoError::Length)?;
        Ok(())
    }

    /// `ContextS.Seal(aad, pt)` (RFC 9180, Section 5.2): `buffer` holds the plaintext followed by
    /// Nt bytes, and afterwards the ciphertext with its tag.
    ///
    /// # Errors
    ///
    /// As [`SuiteCrypto::aead_seal`].
    pub fn seal(&mut self, crypto: &dyn SuiteCrypto, aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError> {
        let lengths = self.suite.lengths();
        let nonce = self.nonce()?;
        crypto.aead_seal(first(&self.key, lengths.aead_key)?, first(&nonce, lengths.aead_nonce)?, aad, buffer)?;
        self.next()
    }

    /// `ContextR.Open(aad, ct)` (RFC 9180, Section 5.2): `buffer` holds the ciphertext with its
    /// tag, and afterwards the plaintext in its first bytes.
    ///
    /// # Errors
    ///
    /// As [`SuiteCrypto::aead_open`].
    pub fn open(&mut self, crypto: &dyn SuiteCrypto, aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError> {
        let lengths = self.suite.lengths();
        let nonce = self.nonce()?;
        crypto.aead_open(first(&self.key, lengths.aead_key)?, first(&nonce, lengths.aead_nonce)?, aad, buffer)?;
        self.next()
    }

    /// `Context.Export(exporter_context, L)` (RFC 9180, Section 5.3), L being the length of
    /// `out`.
    ///
    /// # Errors
    ///
    /// As [`labeled_expand`].
    pub fn export(&self, crypto: &dyn SuiteCrypto, exporter_context: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
        let suite_id = hpke_suite_id(crypto.hpke_ids());
        let secret = first(&self.exporter_secret, self.suite.lengths().hash)?;
        labeled_expand(crypto, &suite_id, secret, b"sec", &[exporter_context], out)
    }

    /// A context whose secrets are all `byte`: for the test of `Debug`.
    #[cfg(test)]
    pub(crate) const fn filled_for_tests(byte: u8) -> Self {
        Self {
            suite: CipherSuite::P256ChaCha20Poly1305Sha256,
            key: [byte; MAX_KEY_LENGTH],
            base_nonce: [byte; MAX_NONCE_LENGTH],
            exporter_secret: [byte; MAX_HASH_LENGTH],
            sequence: 0,
        }
    }
}

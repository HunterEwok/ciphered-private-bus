// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The cryptography of the bus behind one internal interface, so that the provider of a cipher
//! suite can be replaced whole (format 4.9).
//!
//! - [`SuiteCrypto`] is what the core asks of a cipher suite: hash, HMAC, HKDF, authenticated
//!   encryption, key encapsulation and signatures, each on byte slices of the lengths the suite
//!   sets (format 4.2).
//! - [`suite_crypto`] gives the provider of a suite that this build has; each suite is built only
//!   with its cargo feature.
//! - [`drbg`] is `HMAC_DRBG` with SHA-256 of NIST SP 800-90A, the generator of every key and random
//!   value in every suite (`api.md` 2.5).
//! - [`hpke`] is HPKE in its base mode (RFC 9180) over the provider of a suite, for the exchange
//!   with the group owner's tool (format 11).
//!
//! Every function checks the length of each slice it is given and fails with a [`CryptoError`]
//! rather than panicking. No secret is part of an error.

pub mod drbg;
pub mod hpke;
#[cfg(feature = "suite-0x0001")]
mod p256_chacha20poly1305;
mod secrets;

#[cfg(test)]
mod unit_sources;
#[cfg(test)]
mod unit_support;

use crate::codec::CipherSuite;

/// Why a cryptographic operation did not give its result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// A slice has a length the operation does not take.
    Length,
    /// A public key, encapsulation or signature is not a valid encoding of its kind.
    Encoding,
    /// Candidate bytes are not a private key of the algorithm: the caller draws new ones
    /// (FIPS 186-5, Appendix A.2.2; RFC 9180, Section 7.1.3).
    NotAKey,
    /// `AEAD-Open` failed: the tag does not match.
    Open,
    /// A signature does not verify.
    Verify,
    /// `Decap` rejected the encapsulation (format 4.9; RFC 9180, Section 7.1.4).
    Decap,
    /// The output asked for is longer than the function gives (RFC 5869, Section 2.3).
    OutputTooLong,
    /// The generator must be seeded again before it gives more (SP 800-90A, Section 9.3.1).
    ReseedRequired,
}

/// Whose signature: the algorithm of a suite may differ between the two (format 4.2, 4.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signer {
    /// The device signature.
    Device,
    /// The signature of the group owner.
    Owner,
}

/// The HPKE identifiers of a suite (format 11.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HpkeIds {
    /// `kem_id`.
    pub kem: u16,
    /// `kdf_id`.
    pub kdf: u16,
    /// `aead_id`.
    pub aead: u16,
}

/// The lengths of private keys and of the bytes they are made from, which format 4.2 does not
/// list because they never travel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrivateLengths {
    /// The private key of a device signature.
    pub device_private_key: usize,
    /// The private key of the group owner's signature.
    pub owner_private_key: usize,
    /// The candidate bytes of a signature private key (FIPS 186-5, Appendix A.2.2).
    pub signature_candidate: usize,
    /// `Nsk`: the private key of a session key pair (RFC 9180, Section 7.1).
    pub kem_private_key: usize,
    /// The input keying material of `DeriveKeyPair`: at least `Nsk` (RFC 9180, Section 7.1.3).
    pub kem_seed: usize,
    /// The random input of one signature: the additional input of RFC 6979, Section 3.6, or the
    /// fresh randomness of a hedged signature.
    pub signature_randomness: usize,
}

/// What the core asks of the provider of one cipher suite (format 4.9).
///
/// A list of slices stands for their concatenation, so that no caller has to copy parts into
/// one buffer.
pub trait SuiteCrypto: Sync {
    /// The suite.
    fn suite(&self) -> CipherSuite;

    /// The HPKE identifiers of the suite (format 11.2).
    fn hpke_ids(&self) -> HpkeIds;

    /// The lengths of the private keys of the suite.
    fn private_lengths(&self) -> PrivateLengths;

    /// `Hash`: writes Nh bytes into `out`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if `out` is not Nh bytes.
    fn hash(&self, parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError>;

    /// `HMAC` with the hash of the suite (RFC 2104): writes Nh bytes into `out`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if `out` is not Nh bytes.
    fn hmac(&self, key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError>;

    /// `HKDF-Extract(salt, IKM)` (RFC 5869, Section 2.2): writes the Nh-byte PRK into `prk`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if `prk` is not Nh bytes.
    fn hkdf_extract(&self, salt: &[u8], ikm: &[&[u8]], prk: &mut [u8]) -> Result<(), CryptoError>;

    /// `HKDF-Expand(PRK, info, L)` (RFC 5869, Section 2.3), L being the length of `out`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if `prk` is shorter than Nh bytes,
    /// [`CryptoError::OutputTooLong`] if `out` is longer than 255 Nh bytes.
    fn hkdf_expand(&self, prk: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError>;

    /// `AEAD-Seal`: `buffer` holds the plaintext followed by Nt bytes; afterwards it holds the
    /// ciphertext with the tag at its end.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if the key is not Nk bytes, the nonce not Nn bytes, or `buffer`
    /// shorter than Nt bytes.
    fn aead_seal(&self, key: &[u8], nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError>;

    /// `AEAD-Open`: `buffer` holds the ciphertext with the tag at its end; on success its first
    /// bytes, all but the last Nt, hold the plaintext. On failure the plaintext is not released:
    /// `buffer` keeps the ciphertext.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] as for [`Self::aead_seal`], [`CryptoError::Open`] if the tag does
    /// not match.
    fn aead_open(&self, key: &[u8], nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError>;

    /// `DeriveKeyPair(ikm)` of the KEM (RFC 9180, Section 7.1.3): a session key pair.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if a slice has the wrong length, [`CryptoError::NotAKey`] in the
    /// case RFC 9180 calls `DeriveKeyPairError`.
    fn kem_derive_key_pair(&self, ikm: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError>;

    /// `Encap(pkR)` with the ephemeral key pair derived from `ikm` (RFC 9180, Section 4.1):
    /// writes the Nss-byte shared secret and the Nenc-byte encapsulation.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] for a wrong length, [`CryptoError::Encoding`] if the public key is
    /// not one (format 4.9).
    fn kem_encap(&self, public: &[u8], ikm: &[u8], shared: &mut [u8], enc: &mut [u8]) -> Result<(), CryptoError>;

    /// `Decap(enc, skR)`, `public` being the public key of `private` (RFC 9180, Section 4.1).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] for a wrong length, [`CryptoError::Decap`] if the encapsulation is
    /// rejected (format 4.9).
    fn kem_decap(&self, enc: &[u8], private: &[u8], public: &[u8], shared: &mut [u8]) -> Result<(), CryptoError>;

    /// A signature key pair from candidate bytes of the generator (FIPS 186-5, Appendix A.2.2,
    /// for ECDSA).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] for a wrong length, [`CryptoError::NotAKey`] if the candidate is
    /// not a private key: the caller draws a new one.
    fn signature_key_pair(
        &self,
        signer: Signer,
        candidate: &[u8],
        private: &mut [u8],
        public: &mut [u8],
    ) -> Result<(), CryptoError>;

    /// `Sign(private_key, message)` (format 4.9), with `randomness` from the generator of the
    /// core: the signature is hedged, neither purely random nor purely deterministic.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] for a wrong length, [`CryptoError::Encoding`] if the private key
    /// is not one.
    fn sign(
        &self,
        signer: Signer,
        private: &[u8],
        message: &[&[u8]],
        randomness: &[u8],
        signature: &mut [u8],
    ) -> Result<(), CryptoError>;

    /// `Verify(public_key, message, signature)` (format 4.9).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Encoding`] if the public key or the signature is not a valid encoding,
    /// [`CryptoError::Verify`] if the signature does not verify.
    fn verify(&self, signer: Signer, public: &[u8], message: &[&[u8]], signature: &[u8]) -> Result<(), CryptoError>;
}

/// The provider of `suite`, or `None` if this build does not have the suite.
#[must_use]
pub fn suite_crypto(suite: CipherSuite) -> Option<&'static dyn SuiteCrypto> {
    match suite {
        #[cfg(feature = "suite-0x0001")]
        CipherSuite::P256ChaCha20Poly1305Sha256 => Some(&p256_chacha20poly1305::SUITE),
        _ => None,
    }
}

/// Whether two byte strings are equal, in time that depends only on their lengths.
#[must_use]
pub fn equal_in_constant_time(left: &[u8], right: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    left.ct_eq(right).into()
}

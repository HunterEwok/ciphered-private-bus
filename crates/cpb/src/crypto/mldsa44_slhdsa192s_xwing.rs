// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Suite 0x0002, `cpb_mldsa44_slhdsa192s_xwing_chacha20poly1305_sha256` (format 4.4): ML-DSA-44
//! for the device signature, SLH-DSA-SHA2-192s for the owner signature, X-Wing, ChaCha20-Poly1305,
//! SHA-256 and HKDF-SHA256.
//!
//! The signatures are those of [`super::mldsa`] and [`super::slhdsa`], the key encapsulation that
//! of [`super::xwing`], the rest that of [`super::sha256_chacha20poly1305`]. Both signatures are
//! hedged.

#[cfg(any(test, feature = "key-in-library"))]
use super::LibrarySigner;
use super::aead_stream::AeadStream;
use super::mldsa::MlDsa44;
use super::sha256_chacha20poly1305 as common;
use super::short_code::ShortCodeCrypto;
use super::{CryptoError, Feed, PrivateLengths, SignatureLengths, Signer, SuiteCrypto, mldsa, slhdsa, xwing};
use crate::codec::CipherSuite;

/// The provider of suite 0x0002.
pub(super) static SUITE: MlDsa44SlhDsa192sXWing = MlDsa44SlhDsa192sXWing;

/// The provider of suite 0x0002.
#[derive(Debug)]
pub(super) struct MlDsa44SlhDsa192sXWing;

/// The suite of this provider.
const THIS_SUITE: CipherSuite = CipherSuite::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256;

/// Bytes of the input keying material the core draws for `DeriveKeyPair`: as many as the private
/// key it becomes.
const KEM_SEED_LENGTH: usize = xwing::PRIVATE_KEY_LENGTH;

impl SuiteCrypto for MlDsa44SlhDsa192sXWing {
    fn suite(&self) -> CipherSuite {
        THIS_SUITE
    }

    fn private_lengths(&self) -> PrivateLengths {
        PrivateLengths {
            device: SignatureLengths {
                private_key: mldsa::SEED_LENGTH,
                candidate: mldsa::SEED_LENGTH,
                randomness: mldsa::RANDOMNESS_LENGTH,
            },
            owner: SignatureLengths {
                private_key: slhdsa::PRIVATE_KEY_LENGTH,
                candidate: slhdsa::CANDIDATE_LENGTH,
                randomness: slhdsa::RANDOMNESS_LENGTH,
            },
            kem_private_key: xwing::PRIVATE_KEY_LENGTH,
            kem_seed: KEM_SEED_LENGTH,
            kem_encapsulation_randomness: xwing::ENCAPSULATION_RANDOMNESS_LENGTH,
        }
    }

    fn hash(&self, parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        common::hash(parts, out)
    }

    fn hash_fed(&self, feed: Feed<'_>, out: &mut [u8]) -> Result<(), CryptoError> {
        common::hash_fed(feed, out)
    }

    fn hmac(&self, key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        common::hmac(key, parts, out)
    }

    fn hmac_fed(&self, key: &[u8], feed: Feed<'_>, out: &mut [u8]) -> Result<(), CryptoError> {
        common::hmac_fed(key, feed, out)
    }

    fn hkdf_extract(&self, salt: &[u8], ikm: &[&[u8]], prk: &mut [u8]) -> Result<(), CryptoError> {
        common::hkdf_extract(salt, ikm, prk)
    }

    fn hkdf_expand(&self, prk: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        common::hkdf_expand(prk, info, out)
    }

    fn aead_seal(&self, key: &[u8], nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError> {
        common::aead_seal(key, nonce, aad, buffer)
    }

    fn aead_open(&self, key: &[u8], nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError> {
        common::aead_open(key, nonce, aad, buffer)
    }

    fn aead_stream(&self, key: &[u8], nonce: &[u8], aad: &[u8]) -> Result<AeadStream, CryptoError> {
        common::aead_stream(key, nonce, aad)
    }

    fn kem_derive_key_pair(&self, ikm: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
        xwing::derive_key_pair(ikm, private, public)
    }

    fn kem_encap(
        &self,
        public: &[u8],
        randomness: &[u8],
        shared: &mut [u8],
        enc: &mut [u8],
    ) -> Result<(), CryptoError> {
        xwing::encapsulate(public, randomness, shared, enc)
    }

    fn kem_decap(&self, enc: &[u8], private: &[u8], public: &[u8], shared: &mut [u8]) -> Result<(), CryptoError> {
        xwing::decapsulate(enc, private, public, shared)
    }

    #[cfg(any(test, feature = "key-in-library"))]
    fn library_signer(&self) -> &'static dyn LibrarySigner {
        &SUITE
    }

    fn verify(&self, signer: Signer, public: &[u8], message: &[&[u8]], signature: &[u8]) -> Result<(), CryptoError> {
        match signer {
            Signer::Device => mldsa::verify::<MlDsa44>(public, message, signature),
            Signer::Owner => slhdsa::verify(public, message, signature),
        }
    }

    fn short_code(&self) -> Option<&'static dyn ShortCodeCrypto> {
        Some(&super::spake2plus::SPAKE2_PLUS_P256)
    }
}

#[cfg(any(test, feature = "key-in-library"))]
impl LibrarySigner for MlDsa44SlhDsa192sXWing {
    fn device_key_pair(&self, candidate: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
        mldsa::key_pair::<MlDsa44>(candidate, private, public)
    }

    fn owner_key_pair(&self, candidate: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
        slhdsa::key_pair(candidate, private, public)
    }

    fn sign_as_device(
        &self,
        private: &[u8],
        message: &[&[u8]],
        randomness: &[u8],
        signature: &mut [u8],
    ) -> Result<(), CryptoError> {
        mldsa::sign::<MlDsa44>(private, message, randomness, signature)
    }

    fn sign_as_owner(
        &self,
        private: &[u8],
        message: &[&[u8]],
        randomness: &[u8],
        signature: &mut [u8],
    ) -> Result<(), CryptoError> {
        slhdsa::sign(private, message, randomness, signature)
    }
}

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Suite 0x0004, `cpb_mldsa87_mlkem1024_aes256gcm_sha384` (format 4.6): ML-DSA-87 for both
//! signatures, ML-KEM-1024, AES-256-GCM, SHA-384 and HKDF-SHA384.
//!
//! The signatures are those of [`super::mldsa`], the key encapsulation that of
//! [`super::mlkem1024`], the rest that of [`super::sha384_aes256gcm`]. Both signatures are hedged.

#[cfg(any(test, feature = "key-in-library"))]
use super::LibrarySigner;
use super::aead_stream::AeadStream;
use super::mldsa::MlDsa87;
use super::sha384_aes256gcm as common;
use super::short_code::ShortCodeCrypto;
use super::{CryptoError, Feed, PrivateLengths, SignatureLengths, Signer, SuiteCrypto, mldsa, mlkem1024};
use crate::codec::CipherSuite;

/// The provider of suite 0x0004.
pub(super) static SUITE: MlDsa87MlKem1024 = MlDsa87MlKem1024;

/// The provider of suite 0x0004.
#[derive(Debug)]
pub(super) struct MlDsa87MlKem1024;

/// The lengths of an ML-DSA private key as this crate keeps it, its seed xi, and of `rnd`: the same
/// for every parameter set (FIPS 204, Algorithms 1 and 2).
const MLDSA_LENGTHS: SignatureLengths = SignatureLengths {
    private_key: mldsa::SEED_LENGTH,
    candidate: mldsa::SEED_LENGTH,
    randomness: mldsa::RANDOMNESS_LENGTH,
};

/// The suite of this provider.
const THIS_SUITE: CipherSuite = CipherSuite::MlDsa87MlKem1024Aes256GcmSha384;

/// Bytes of the input keying material the core draws for a session key pair: the seed itself.
const KEM_SEED_LENGTH: usize = mlkem1024::PRIVATE_KEY_LENGTH;

impl SuiteCrypto for MlDsa87MlKem1024 {
    fn suite(&self) -> CipherSuite {
        THIS_SUITE
    }

    fn private_lengths(&self) -> PrivateLengths {
        PrivateLengths {
            device: MLDSA_LENGTHS,
            owner: MLDSA_LENGTHS,
            kem_private_key: mlkem1024::PRIVATE_KEY_LENGTH,
            kem_seed: KEM_SEED_LENGTH,
            kem_encapsulation_randomness: mlkem1024::ENCAPSULATION_RANDOMNESS_LENGTH,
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
        mlkem1024::derive_key_pair(ikm, private, public)
    }

    fn kem_encap(
        &self,
        public: &[u8],
        randomness: &[u8],
        shared: &mut [u8],
        enc: &mut [u8],
    ) -> Result<(), CryptoError> {
        mlkem1024::encapsulate(public, randomness, shared, enc)
    }

    fn kem_decap(&self, enc: &[u8], private: &[u8], public: &[u8], shared: &mut [u8]) -> Result<(), CryptoError> {
        mlkem1024::decapsulate(enc, private, public, shared)
    }

    #[cfg(any(test, feature = "key-in-library"))]
    fn library_signer(&self) -> &'static dyn LibrarySigner {
        &SUITE
    }

    fn verify(&self, signer: Signer, public: &[u8], message: &[&[u8]], signature: &[u8]) -> Result<(), CryptoError> {
        // Both signers use ML-DSA-87 (format 4.6).
        let (Signer::Device | Signer::Owner) = signer;
        mldsa::verify::<MlDsa87>(public, message, signature)
    }

    fn short_code(&self) -> Option<&'static dyn ShortCodeCrypto> {
        Some(&super::spake2plus::SPAKE2_PLUS_P384)
    }
}

#[cfg(any(test, feature = "key-in-library"))]
impl LibrarySigner for MlDsa87MlKem1024 {
    fn device_key_pair(&self, candidate: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
        mldsa::key_pair::<MlDsa87>(candidate, private, public)
    }

    fn owner_key_pair(&self, candidate: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
        mldsa::key_pair::<MlDsa87>(candidate, private, public)
    }

    fn sign_as_device(
        &self,
        private: &[u8],
        message: &[&[u8]],
        randomness: &[u8],
        signature: &mut [u8],
    ) -> Result<(), CryptoError> {
        mldsa::sign::<MlDsa87>(private, message, randomness, signature)
    }

    fn sign_as_owner(
        &self,
        private: &[u8],
        message: &[&[u8]],
        randomness: &[u8],
        signature: &mut [u8],
    ) -> Result<(), CryptoError> {
        mldsa::sign::<MlDsa87>(private, message, randomness, signature)
    }
}

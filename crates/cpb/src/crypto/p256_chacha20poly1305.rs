// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Suite 0x0001, `cpb_p256_chacha20poly1305_sha256` (format 4.3): ECDSA over P-256 with SHA-256
//! for both signatures, DHKEM(P-256, HKDF-SHA256), ChaCha20-Poly1305, SHA-256 and HKDF-SHA256.
//!
//! The elliptic curve and ECDSA are those of the `RustCrypto` crates; SHA-256, HMAC, HKDF and
//! ChaCha20-Poly1305 are those of [`super::sha256_chacha20poly1305`]. DHKEM is written here from
//! RFC 9180, Section 4.1, on their P-256.
//!
//! A signature is hedged: its value k is that of RFC 6979 with the additional input of its
//! Section 3.6, 32 bytes from the generator of the core, so it is neither purely random nor
//! purely deterministic.

use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{NonZeroScalar, PublicKey};
#[cfg(any(test, feature = "key-in-library"))]
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

#[cfg(any(test, feature = "key-in-library"))]
use super::LibrarySigner;
use super::aead_stream::AeadStream;
use super::dhkem::{kem_suite_id, labeled_expand, labeled_extract};
use super::sha256_chacha20poly1305::{self as common, HASH_LENGTH, check_length, sha256};
use super::short_code::ShortCodeCrypto;
use super::{CryptoError, Feed, PrivateLengths, SignatureLengths, Signer, SuiteCrypto, check_signed_parts};
use crate::codec::CipherSuite;

/// The provider of suite 0x0001.
pub(super) static SUITE: P256ChaCha20Poly1305 = P256ChaCha20Poly1305;

/// The provider of suite 0x0001.
#[derive(Debug)]
pub(super) struct P256ChaCha20Poly1305;

/// The suite of this provider.
const THIS_SUITE: CipherSuite = CipherSuite::P256ChaCha20Poly1305Sha256;

/// `kem_id` of DHKEM(P-256, HKDF-SHA256) (RFC 9180, Section 7.1).
const KEM_ID: u16 = 0x0010;

/// Bytes of a scalar of P-256, `Nsk` (RFC 9180, Section 7.1).
const SCALAR_LENGTH: usize = 32;
/// Bytes of an uncompressed point of P-256, `Npk` and `Nenc` (RFC 9180, Section 7.1; format 4.3).
const POINT_LENGTH: usize = 65;
/// The first byte of an uncompressed point (SEC 1, Section 2.3.3).
const UNCOMPRESSED_POINT: u8 = 0x04;
/// Bytes of a signature: r and s, 32 bytes each (format 4.3).
const SIGNATURE_LENGTH: usize = 64;
/// Bytes of the additional input of RFC 6979, Section 3.6, in a hedged signature.
const SIGNATURE_RANDOMNESS: usize = 32;
/// The last counter of `DeriveKeyPair` before `DeriveKeyPairError` (RFC 9180, Section 7.1.3).
const LAST_CANDIDATE: u8 = 255;
/// `bitmask` of `DeriveKeyPair` for P-256 (RFC 9180, Section 7.1.3).
const CANDIDATE_BITMASK: u8 = 0xFF;

/// The public key of an uncompressed point; the identity and every other encoding are refused.
fn public_key(bytes: &[u8]) -> Result<PublicKey, CryptoError> {
    check_length(bytes, POINT_LENGTH)?;
    if bytes.first() != Some(&UNCOMPRESSED_POINT) {
        return Err(CryptoError::Encoding);
    }
    PublicKey::from_sec1_bytes(bytes).map_err(|_| CryptoError::Encoding)
}

/// The scalar of a private key: 32 bytes, from 1 to n - 1.
///
/// The scalar is erased when it is dropped, on every path out of its user.
fn private_scalar(bytes: &[u8]) -> Result<Zeroizing<NonZeroScalar>, CryptoError> {
    check_length(bytes, SCALAR_LENGTH)?;
    let mut repr = Zeroizing::new(p256::FieldBytes::default());
    repr.copy_from_slice(bytes);
    NonZeroScalar::from_repr(*repr).into_option().map(Zeroizing::new).ok_or(CryptoError::NotAKey)
}

/// The signature `r || s` of `digest` with `k` of RFC 6979, Section 3.2, and `additional` as the
/// additional data of Section 3.6: the randomness of a hedged signature, or none for the
/// deterministic signature of the RFC.
#[cfg(any(test, feature = "key-in-library"))]
pub(super) fn sign_digest(scalar: &NonZeroScalar, digest: &[u8], additional: &[u8]) -> [u8; SIGNATURE_LENGTH] {
    let (value, _) = ecdsa::hazmat::sign_prehashed_rfc6979::<p256::NistP256, Sha256>(scalar, digest, additional);
    value.to_bytes().into()
}

/// Writes the uncompressed point of `public` into `out`.
fn write_point(public: &PublicKey, out: &mut [u8]) -> Result<(), CryptoError> {
    check_length(out, POINT_LENGTH)?;
    out.copy_from_slice(public.to_sec1_point(false).as_bytes());
    Ok(())
}

/// The x coordinate of `private` times `public`, `DH(skX, pkY)` of RFC 9180, Section 4.1.
pub(super) fn diffie_hellman(private: &[u8], public: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
    check_length(out, SCALAR_LENGTH)?;
    let scalar = private_scalar(private).map_err(|_| CryptoError::Encoding)?;
    let point = public_key(public)?;
    let shared = p256::ecdh::diffie_hellman(&*scalar, point.as_affine());
    out.copy_from_slice(shared.raw_secret_bytes());
    Ok(())
}

impl P256ChaCha20Poly1305 {
    /// `ExtractAndExpand(dh, kem_context)` (RFC 9180, Section 4.1).
    fn extract_and_expand(&self, dh: &[u8], enc: &[u8], public: &[u8], shared: &mut [u8]) -> Result<(), CryptoError> {
        check_length(shared, HASH_LENGTH)?;
        let suite_id = kem_suite_id(KEM_ID);
        let mut prk = Zeroizing::new([0; HASH_LENGTH]);
        labeled_extract(self, &suite_id, b"eae_prk", dh, &mut *prk)?;
        labeled_expand(self, &suite_id, &*prk, b"shared_secret", [enc, public], shared)
    }
}

/// The key pair of the private key in `candidate`, the same for both signers.
#[cfg(any(test, feature = "key-in-library"))]
fn make_key_pair(candidate: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
    check_length(private, SCALAR_LENGTH)?;
    check_length(public, POINT_LENGTH)?;
    let scalar = private_scalar(candidate)?;
    private.copy_from_slice(candidate);
    write_point(&PublicKey::from_secret_scalar(&scalar), public)
}

/// `Sign`, the same for both signers.
#[cfg(any(test, feature = "key-in-library"))]
fn sign(private: &[u8], message: &[&[u8]], randomness: &[u8], signature: &mut [u8]) -> Result<(), CryptoError> {
    check_length(randomness, SIGNATURE_RANDOMNESS)?;
    check_length(signature, SIGNATURE_LENGTH)?;
    check_signed_parts(message)?;
    let scalar = private_scalar(private).map_err(|error| match error {
        CryptoError::NotAKey => CryptoError::Encoding,
        other => other,
    })?;
    signature.copy_from_slice(&sign_digest(&scalar, &sha256(message), randomness));
    Ok(())
}

impl SuiteCrypto for P256ChaCha20Poly1305 {
    fn suite(&self) -> CipherSuite {
        THIS_SUITE
    }

    fn private_lengths(&self) -> PrivateLengths {
        let signature =
            SignatureLengths { private_key: SCALAR_LENGTH, candidate: SCALAR_LENGTH, randomness: SIGNATURE_RANDOMNESS };
        PrivateLengths {
            device: signature,
            owner: signature,
            kem_private_key: SCALAR_LENGTH,
            kem_seed: SCALAR_LENGTH,
            kem_encapsulation_randomness: SCALAR_LENGTH,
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
        if ikm.len() < SCALAR_LENGTH {
            return Err(CryptoError::Length);
        }
        check_length(private, SCALAR_LENGTH)?;
        check_length(public, POINT_LENGTH)?;
        let suite_id = kem_suite_id(KEM_ID);
        let mut prk = Zeroizing::new([0; HASH_LENGTH]);
        let found = labeled_extract(self, &suite_id, b"dkp_prk", ikm, &mut *prk).and_then(|()| {
            for counter in 0..=LAST_CANDIDATE {
                labeled_expand(self, &suite_id, &*prk, b"candidate", [&[counter], &[]], private)?;
                if let Some(byte) = private.first_mut() {
                    *byte &= CANDIDATE_BITMASK;
                }
                if let Ok(scalar) = private_scalar(private) {
                    return write_point(&PublicKey::from_secret_scalar(&scalar), public);
                }
            }
            Err(CryptoError::NotAKey)
        });
        // A key pair that could not be made leaves no candidate behind.
        if found.is_err() {
            private.zeroize();
        }
        found
    }

    fn kem_encap(
        &self,
        public: &[u8],
        randomness: &[u8],
        shared: &mut [u8],
        enc: &mut [u8],
    ) -> Result<(), CryptoError> {
        public_key(public)?;
        check_length(enc, POINT_LENGTH)?;
        let mut ephemeral = Zeroizing::new([0; SCALAR_LENGTH]);
        let mut dh = Zeroizing::new([0; SCALAR_LENGTH]);
        // The randomness is the input keying material of the ephemeral key pair (RFC 9180,
        // Section 4.1), at least Nsk bytes as `DeriveKeyPair` asks.
        self.kem_derive_key_pair(randomness, &mut *ephemeral, enc)?;
        diffie_hellman(&*ephemeral, public, &mut *dh)?;
        self.extract_and_expand(&*dh, enc, public, shared)
    }

    fn kem_decap(&self, enc: &[u8], private: &[u8], public: &[u8], shared: &mut [u8]) -> Result<(), CryptoError> {
        check_length(enc, POINT_LENGTH)?;
        check_length(private, SCALAR_LENGTH)?;
        check_length(public, POINT_LENGTH)?;
        let mut dh = Zeroizing::new([0; SCALAR_LENGTH]);
        diffie_hellman(private, enc, &mut *dh).map_err(|_| CryptoError::Decap)?;
        self.extract_and_expand(&*dh, enc, public, shared)
    }

    #[cfg(any(test, feature = "key-in-library"))]
    fn library_signer(&self) -> &'static dyn LibrarySigner {
        &SUITE
    }

    fn verify(&self, _signer: Signer, public: &[u8], message: &[&[u8]], signature: &[u8]) -> Result<(), CryptoError> {
        check_signed_parts(message)?;
        let key = VerifyingKey::from(public_key(public)?);
        check_length(signature, SIGNATURE_LENGTH).map_err(|_| CryptoError::Encoding)?;
        let value = Signature::from_slice(signature).map_err(|_| CryptoError::Encoding)?;
        key.verify_prehash(&sha256(message), &value).map_err(|_| CryptoError::Verify)
    }

    fn short_code(&self) -> Option<&'static dyn ShortCodeCrypto> {
        Some(&super::spake2plus::SPAKE2_PLUS_P256)
    }
}

#[cfg(any(test, feature = "key-in-library"))]
impl LibrarySigner for P256ChaCha20Poly1305 {
    fn device_key_pair(&self, candidate: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
        make_key_pair(candidate, private, public)
    }

    fn owner_key_pair(&self, candidate: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
        make_key_pair(candidate, private, public)
    }

    fn sign_as_device(
        &self,
        private: &[u8],
        message: &[&[u8]],
        randomness: &[u8],
        signature: &mut [u8],
    ) -> Result<(), CryptoError> {
        sign(private, message, randomness, signature)
    }

    fn sign_as_owner(
        &self,
        private: &[u8],
        message: &[&[u8]],
        randomness: &[u8],
        signature: &mut [u8],
    ) -> Result<(), CryptoError> {
        sign(private, message, randomness, signature)
    }
}

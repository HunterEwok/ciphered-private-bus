// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Suite 0x0001, `cpb_p256_chacha20poly1305_sha256` (format 4.3): ECDSA over P-256 with SHA-256
//! for both signatures, DHKEM(P-256, HKDF-SHA256), ChaCha20-Poly1305, SHA-256 and HKDF-SHA256.
//!
//! The elliptic curve, ECDSA, ChaCha20-Poly1305, SHA-256, HMAC and HKDF are those of the
//! `RustCrypto` crates. DHKEM is written here from RFC 9180, Section 4.1, on their P-256.
//!
//! A signature is hedged: its value k is that of RFC 6979 with the additional input of its
//! Section 3.6, 32 bytes from the generator of the core, so it is neither purely random nor
//! purely deterministic.

use chacha20poly1305::aead::{AeadInOut, KeyInit as AeadKeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use hkdf::{Hkdf, HkdfExtract};
use hmac::{Hmac, KeyInit, Mac};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{NonZeroScalar, PublicKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use super::hpke::{kem_suite_id, labeled_expand, labeled_extract};
use super::{CryptoError, HpkeIds, PrivateLengths, Signer, SuiteCrypto};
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
/// `kdf_id` of HKDF-SHA256 (RFC 9180, Section 7.2).
const KDF_ID: u16 = 0x0001;
/// `aead_id` of `ChaCha20Poly1305` (RFC 9180, Section 7.3).
const AEAD_ID: u16 = 0x0003;

/// Bytes of a scalar of P-256, `Nsk` (RFC 9180, Section 7.1).
const SCALAR_LENGTH: usize = 32;
/// Bytes of an uncompressed point of P-256, `Npk` and `Nenc` (RFC 9180, Section 7.1; format 4.3).
const POINT_LENGTH: usize = 65;
/// The first byte of an uncompressed point (SEC 1, Section 2.3.3).
const UNCOMPRESSED_POINT: u8 = 0x04;
/// Bytes of SHA-256 output: `Nh`, `Nsecret` of the KEM.
const HASH_LENGTH: usize = 32;
/// Bytes of a signature: r and s, 32 bytes each (format 4.3).
const SIGNATURE_LENGTH: usize = 64;
/// Bytes of the additional input of RFC 6979, Section 3.6, in a hedged signature.
const SIGNATURE_RANDOMNESS: usize = 32;
/// Bytes of a ChaCha20-Poly1305 key, nonce and tag (RFC 8439, Section 2.8).
const AEAD_KEY_LENGTH: usize = 32;
const AEAD_NONCE_LENGTH: usize = 12;
const AEAD_TAG_LENGTH: usize = 16;
/// The largest output of HKDF-SHA256, 255 · `HashLen` (RFC 5869, Section 2.3).
const MAX_EXPAND_LENGTH: usize = 255 * HASH_LENGTH;
/// The last counter of `DeriveKeyPair` before `DeriveKeyPairError` (RFC 9180, Section 7.1.3).
const LAST_CANDIDATE: u8 = 255;
/// `bitmask` of `DeriveKeyPair` for P-256 (RFC 9180, Section 7.1.3).
const CANDIDATE_BITMASK: u8 = 0xFF;

type HmacSha256 = Hmac<Sha256>;

/// `len(slice) == expected`.
const fn check_length(slice: &[u8], expected: usize) -> Result<(), CryptoError> {
    if slice.len() == expected { Ok(()) } else { Err(CryptoError::Length) }
}

/// The public key of an uncompressed point; the identity and every other encoding are refused.
fn public_key(bytes: &[u8]) -> Result<PublicKey, CryptoError> {
    check_length(bytes, POINT_LENGTH)?;
    if bytes.first() != Some(&UNCOMPRESSED_POINT) {
        return Err(CryptoError::Encoding);
    }
    PublicKey::from_sec1_bytes(bytes).map_err(|_| CryptoError::Encoding)
}

/// The scalar of a private key: 32 bytes, from 1 to n - 1.
fn private_scalar(bytes: &[u8]) -> Result<NonZeroScalar, CryptoError> {
    check_length(bytes, SCALAR_LENGTH)?;
    let mut repr = p256::FieldBytes::default();
    repr.copy_from_slice(bytes);
    let scalar = NonZeroScalar::from_repr(repr).into_option().ok_or(CryptoError::NotAKey);
    repr.zeroize();
    scalar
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
    let shared = p256::ecdh::diffie_hellman(scalar, point.as_affine());
    out.copy_from_slice(shared.raw_secret_bytes());
    Ok(())
}

/// SHA-256 of the concatenation of `parts`.
fn sha256(parts: &[&[u8]]) -> [u8; HASH_LENGTH] {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update(part);
    }
    digest.finalize().into()
}

impl P256ChaCha20Poly1305 {
    /// `ExtractAndExpand(dh, kem_context)` (RFC 9180, Section 4.1).
    fn extract_and_expand(&self, dh: &[u8], enc: &[u8], public: &[u8], shared: &mut [u8]) -> Result<(), CryptoError> {
        check_length(shared, HASH_LENGTH)?;
        let suite_id = kem_suite_id(KEM_ID);
        let mut prk = [0; HASH_LENGTH];
        let result = labeled_extract(self, &suite_id, &[], b"eae_prk", &[dh], &mut prk)
            .and_then(|()| labeled_expand(self, &suite_id, &prk, b"shared_secret", &[enc, public], shared));
        prk.zeroize();
        result
    }
}

impl SuiteCrypto for P256ChaCha20Poly1305 {
    fn suite(&self) -> CipherSuite {
        THIS_SUITE
    }

    fn hpke_ids(&self) -> HpkeIds {
        HpkeIds { kem: KEM_ID, kdf: KDF_ID, aead: AEAD_ID }
    }

    fn private_lengths(&self) -> PrivateLengths {
        PrivateLengths {
            device_private_key: SCALAR_LENGTH,
            owner_private_key: SCALAR_LENGTH,
            signature_candidate: SCALAR_LENGTH,
            kem_private_key: SCALAR_LENGTH,
            kem_seed: SCALAR_LENGTH,
            signature_randomness: SIGNATURE_RANDOMNESS,
        }
    }

    fn hash(&self, parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        check_length(out, HASH_LENGTH)?;
        out.copy_from_slice(&sha256(parts));
        Ok(())
    }

    fn hmac(&self, key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        check_length(out, HASH_LENGTH)?;
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).map_err(|_| CryptoError::Length)?;
        for part in parts {
            mac.update(part);
        }
        out.copy_from_slice(&mac.finalize().into_bytes());
        Ok(())
    }

    fn hkdf_extract(&self, salt: &[u8], ikm: &[&[u8]], prk: &mut [u8]) -> Result<(), CryptoError> {
        check_length(prk, HASH_LENGTH)?;
        let mut extract = HkdfExtract::<Sha256>::new(Some(salt));
        for part in ikm {
            extract.input_ikm(part);
        }
        let (output, _) = extract.finalize();
        prk.copy_from_slice(&output);
        Ok(())
    }

    fn hkdf_expand(&self, prk: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        if out.len() > MAX_EXPAND_LENGTH {
            return Err(CryptoError::OutputTooLong);
        }
        let hkdf = Hkdf::<Sha256>::from_prk(prk).map_err(|_| CryptoError::Length)?;
        hkdf.expand_multi_info(info, out).map_err(|_| CryptoError::OutputTooLong)
    }

    fn aead_seal(&self, key: &[u8], nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError> {
        check_length(key, AEAD_KEY_LENGTH)?;
        check_length(nonce, AEAD_NONCE_LENGTH)?;
        let plaintext_length = buffer.len().checked_sub(AEAD_TAG_LENGTH).ok_or(CryptoError::Length)?;
        let cipher = <ChaCha20Poly1305 as AeadKeyInit>::new_from_slice(key).map_err(|_| CryptoError::Length)?;
        let nonce = Nonce::try_from(nonce).map_err(|_| CryptoError::Length)?;
        let (plaintext, tag_out) = buffer.split_at_mut(plaintext_length);
        let tag = cipher.encrypt_inout_detached(&nonce, aad, plaintext.into()).map_err(|_| CryptoError::Length)?;
        tag_out.copy_from_slice(&tag);
        Ok(())
    }

    fn aead_open(&self, key: &[u8], nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError> {
        check_length(key, AEAD_KEY_LENGTH)?;
        check_length(nonce, AEAD_NONCE_LENGTH)?;
        let ciphertext_length = buffer.len().checked_sub(AEAD_TAG_LENGTH).ok_or(CryptoError::Length)?;
        let cipher = <ChaCha20Poly1305 as AeadKeyInit>::new_from_slice(key).map_err(|_| CryptoError::Length)?;
        let nonce = Nonce::try_from(nonce).map_err(|_| CryptoError::Length)?;
        let (ciphertext, tag) = buffer.split_at_mut(ciphertext_length);
        let tag = Tag::try_from(&*tag).map_err(|_| CryptoError::Length)?;
        cipher.decrypt_inout_detached(&nonce, aad, ciphertext.into(), &tag).map_err(|_| CryptoError::Open)
    }

    fn kem_derive_key_pair(&self, ikm: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
        if ikm.len() < SCALAR_LENGTH {
            return Err(CryptoError::Length);
        }
        check_length(private, SCALAR_LENGTH)?;
        check_length(public, POINT_LENGTH)?;
        let suite_id = kem_suite_id(KEM_ID);
        let mut prk = [0; HASH_LENGTH];
        labeled_extract(self, &suite_id, &[], b"dkp_prk", &[ikm], &mut prk)?;
        let mut found = Err(CryptoError::NotAKey);
        for counter in 0..=LAST_CANDIDATE {
            labeled_expand(self, &suite_id, &prk, b"candidate", &[&[counter]], private)?;
            if let Some(byte) = private.first_mut() {
                *byte &= CANDIDATE_BITMASK;
            }
            if let Ok(scalar) = private_scalar(private) {
                found = write_point(&PublicKey::from_secret_scalar(&scalar), public);
                break;
            }
        }
        prk.zeroize();
        if found.is_err() {
            private.zeroize();
        }
        found
    }

    fn kem_encap(&self, public: &[u8], ikm: &[u8], shared: &mut [u8], enc: &mut [u8]) -> Result<(), CryptoError> {
        public_key(public)?;
        check_length(enc, POINT_LENGTH)?;
        let mut ephemeral = [0; SCALAR_LENGTH];
        let mut dh = [0; SCALAR_LENGTH];
        let result = self
            .kem_derive_key_pair(ikm, &mut ephemeral, enc)
            .and_then(|()| diffie_hellman(&ephemeral, public, &mut dh))
            .and_then(|()| self.extract_and_expand(&dh, enc, public, shared));
        ephemeral.zeroize();
        dh.zeroize();
        result
    }

    fn kem_decap(&self, enc: &[u8], private: &[u8], public: &[u8], shared: &mut [u8]) -> Result<(), CryptoError> {
        check_length(enc, POINT_LENGTH)?;
        check_length(private, SCALAR_LENGTH)?;
        check_length(public, POINT_LENGTH)?;
        let mut dh = [0; SCALAR_LENGTH];
        let result = diffie_hellman(private, enc, &mut dh)
            .map_err(|_| CryptoError::Decap)
            .and_then(|()| self.extract_and_expand(&dh, enc, public, shared));
        dh.zeroize();
        result
    }

    fn signature_key_pair(
        &self,
        _signer: Signer,
        candidate: &[u8],
        private: &mut [u8],
        public: &mut [u8],
    ) -> Result<(), CryptoError> {
        check_length(private, SCALAR_LENGTH)?;
        check_length(public, POINT_LENGTH)?;
        let scalar = private_scalar(candidate)?;
        private.copy_from_slice(candidate);
        write_point(&PublicKey::from_secret_scalar(&scalar), public)
    }

    fn sign(
        &self,
        _signer: Signer,
        private: &[u8],
        message: &[&[u8]],
        randomness: &[u8],
        signature: &mut [u8],
    ) -> Result<(), CryptoError> {
        check_length(randomness, SIGNATURE_RANDOMNESS)?;
        check_length(signature, SIGNATURE_LENGTH)?;
        let scalar = private_scalar(private).map_err(|_| CryptoError::Encoding)?;
        let digest = sha256(message);
        let (value, _) = ecdsa::hazmat::sign_prehashed_rfc6979::<p256::NistP256, Sha256>(&scalar, &digest, randomness);
        signature.copy_from_slice(&value.to_bytes());
        Ok(())
    }

    fn verify(&self, _signer: Signer, public: &[u8], message: &[&[u8]], signature: &[u8]) -> Result<(), CryptoError> {
        let key = VerifyingKey::from(public_key(public)?);
        check_length(signature, SIGNATURE_LENGTH).map_err(|_| CryptoError::Encoding)?;
        let value = Signature::from_slice(signature).map_err(|_| CryptoError::Encoding)?;
        key.verify_prehash(&sha256(message), &value).map_err(|_| CryptoError::Verify)
    }
}

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! SHA-384, HMAC-SHA384 and HKDF-SHA384, and AES-256-GCM: the hash, key derivation and
//! authenticated encryption of suite 0x0004 (format 4.6).

use aes_gcm::aead::{AeadInOut, KeyInit as AeadKeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use hkdf::{Hkdf, HkdfExtract};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha384};

use super::{CryptoError, Feed};

/// Bytes of SHA-384 output, Nh (format 4.2).
pub(super) const HASH_LENGTH: usize = 48;
/// Bytes of an AES-256-GCM key, nonce and tag (RFC 5116, Section 5.2).
pub(super) const AEAD_KEY_LENGTH: usize = 32;
pub(super) const AEAD_NONCE_LENGTH: usize = 12;
pub(super) const AEAD_TAG_LENGTH: usize = 16;
/// The largest output of HKDF-SHA384, 255 · `HashLen` (RFC 5869, Section 2.3).
const MAX_EXPAND_LENGTH: usize = 255 * HASH_LENGTH;

type HmacSha384 = Hmac<Sha384>;

/// `len(slice) == expected`.
const fn check_length(slice: &[u8], expected: usize) -> Result<(), CryptoError> {
    if slice.len() == expected { Ok(()) } else { Err(CryptoError::Length) }
}

/// `Hash` (format 4.9): SHA-384 of the concatenation of `parts`, Nh bytes into `out`.
pub(super) fn hash(parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
    check_length(out, HASH_LENGTH)?;
    let mut digest = Sha384::new();
    for part in parts {
        digest.update(part);
    }
    out.copy_from_slice(&digest.finalize());
    Ok(())
}

/// `Hash` of the bytes that `feed` passes on (see [`SuiteCrypto::hash_fed`]).
///
/// [`SuiteCrypto::hash_fed`]: super::SuiteCrypto::hash_fed
pub(super) fn hash_fed(feed: Feed<'_>, out: &mut [u8]) -> Result<(), CryptoError> {
    check_length(out, HASH_LENGTH)?;
    let mut digest = Sha384::new();
    feed(&mut |bytes| digest.update(bytes));
    out.copy_from_slice(&digest.finalize());
    Ok(())
}

/// `HMAC` with SHA-384 (RFC 2104).
pub(super) fn hmac(key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
    check_length(out, HASH_LENGTH)?;
    let mut mac = <HmacSha384 as KeyInit>::new_from_slice(key).map_err(|_| CryptoError::Length)?;
    for part in parts {
        mac.update(part);
    }
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(())
}

/// `HMAC` with SHA-384 of the bytes that `feed` passes on.
pub(super) fn hmac_fed(key: &[u8], feed: Feed<'_>, out: &mut [u8]) -> Result<(), CryptoError> {
    check_length(out, HASH_LENGTH)?;
    let mut mac = <HmacSha384 as KeyInit>::new_from_slice(key).map_err(|_| CryptoError::Length)?;
    feed(&mut |bytes| mac.update(bytes));
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(())
}

/// `HKDF-Extract` with SHA-384 (RFC 5869, Section 2.2).
pub(super) fn hkdf_extract(salt: &[u8], ikm: &[&[u8]], prk: &mut [u8]) -> Result<(), CryptoError> {
    check_length(prk, HASH_LENGTH)?;
    let mut extract = HkdfExtract::<Sha384>::new(Some(salt));
    for part in ikm {
        extract.input_ikm(part);
    }
    let (output, _) = extract.finalize();
    prk.copy_from_slice(&output);
    Ok(())
}

/// `HKDF-Expand` with SHA-384 (RFC 5869, Section 2.3).
pub(super) fn hkdf_expand(prk: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
    if out.len() > MAX_EXPAND_LENGTH {
        return Err(CryptoError::OutputTooLong);
    }
    let hkdf = Hkdf::<Sha384>::from_prk(prk).map_err(|_| CryptoError::Length)?;
    hkdf.expand_multi_info(info, out).map_err(|_| CryptoError::OutputTooLong)
}

/// `AEAD-Seal` with AES-256-GCM (RFC 5116, Section 5.2), in place.
pub(super) fn aead_seal(key: &[u8], nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError> {
    check_length(key, AEAD_KEY_LENGTH)?;
    check_length(nonce, AEAD_NONCE_LENGTH)?;
    let plaintext_length = buffer.len().checked_sub(AEAD_TAG_LENGTH).ok_or(CryptoError::Length)?;
    let cipher = <Aes256Gcm as AeadKeyInit>::new_from_slice(key).map_err(|_| CryptoError::Length)?;
    let nonce = Nonce::try_from(nonce).map_err(|_| CryptoError::Length)?;
    let (plaintext, tag_out) = buffer.split_at_mut(plaintext_length);
    let tag = cipher.encrypt_inout_detached(&nonce, aad, plaintext.into()).map_err(|_| CryptoError::Length)?;
    tag_out.copy_from_slice(&tag);
    Ok(())
}

/// `AEAD-Open` with AES-256-GCM (RFC 5116, Section 5.2), in place.
pub(super) fn aead_open(key: &[u8], nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError> {
    check_length(key, AEAD_KEY_LENGTH)?;
    check_length(nonce, AEAD_NONCE_LENGTH)?;
    let ciphertext_length = buffer.len().checked_sub(AEAD_TAG_LENGTH).ok_or(CryptoError::Length)?;
    let cipher = <Aes256Gcm as AeadKeyInit>::new_from_slice(key).map_err(|_| CryptoError::Length)?;
    let nonce = Nonce::try_from(nonce).map_err(|_| CryptoError::Length)?;
    let (ciphertext, tag) = buffer.split_at_mut(ciphertext_length);
    let tag = Tag::try_from(&*tag).map_err(|_| CryptoError::Length)?;
    cipher.decrypt_inout_detached(&nonce, aad, ciphertext.into(), &tag).map_err(|_| CryptoError::Open)
}

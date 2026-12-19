// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! SM3, HMAC-SM3 and HKDF-SM3, and SM4 in GCM: the hash, key derivation and authenticated
//! encryption of suite 0x0006 (format 4.8; RFC 8998, Sections 3.4, 3.5 and 3.5.1).
//!
//! - SM3 is that of the `sm3` crate, SM4 that of the `sm4` crate; HMAC and HKDF are those of the
//!   `hmac` and `hkdf` crates over SM3.
//! - `AEAD_SM4_GCM` is GCM of NIST SP 800-38D over SM4 with a 12-byte nonce and a 16-byte tag
//!   (RFC 8998, Section 3.5.1), the GCM of the `aes-gcm` crate over the block cipher SM4.

use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{AeadInOut, KeyInit as AeadKeyInit};
use aes_gcm::{AesGcm, Nonce, Tag};
use hkdf::{Hkdf, HkdfExtract};
use hmac::{Hmac, KeyInit, Mac};
use sm3::{Digest, Sm3};
use sm4::Sm4;

use super::{CryptoError, Feed};

/// Bytes of SM3 output, Nh (format 4.2).
pub(super) const HASH_LENGTH: usize = 32;
/// Bytes of an SM4 key, and of the nonce and tag of `AEAD_SM4_GCM` (RFC 8998, Section 3.5.1).
pub(super) const AEAD_KEY_LENGTH: usize = 16;
pub(super) const AEAD_NONCE_LENGTH: usize = 12;
pub(super) const AEAD_TAG_LENGTH: usize = 16;
/// The largest output of HKDF-SM3, 255 · `HashLen` (RFC 5869, Section 2.3).
const MAX_EXPAND_LENGTH: usize = 255 * HASH_LENGTH;

type HmacSm3 = Hmac<Sm3>;
/// GCM over SM4 with a 96-bit nonce and a 128-bit tag.
type Sm4Gcm = AesGcm<Sm4, U12>;

/// `len(slice) == expected`.
const fn check_length(slice: &[u8], expected: usize) -> Result<(), CryptoError> {
    if slice.len() == expected { Ok(()) } else { Err(CryptoError::Length) }
}

/// `Hash` (format 4.9): SM3 of the concatenation of `parts`.
pub(super) fn sm3(parts: &[&[u8]]) -> [u8; HASH_LENGTH] {
    let mut digest = Sm3::new();
    for part in parts {
        digest.update(part);
    }
    digest.finalize().into()
}

/// `Hash` written into `out`.
pub(super) fn hash(parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
    check_length(out, HASH_LENGTH)?;
    out.copy_from_slice(&sm3(parts));
    Ok(())
}

/// `Hash` of the bytes that `feed` passes on (see [`SuiteCrypto::hash_fed`]).
///
/// [`SuiteCrypto::hash_fed`]: super::SuiteCrypto::hash_fed
pub(super) fn hash_fed(feed: Feed<'_>, out: &mut [u8]) -> Result<(), CryptoError> {
    check_length(out, HASH_LENGTH)?;
    let mut digest = Sm3::new();
    feed(&mut |bytes| digest.update(bytes));
    out.copy_from_slice(&digest.finalize());
    Ok(())
}

/// `HMAC` with SM3 (RFC 2104).
pub(super) fn hmac(key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
    check_length(out, HASH_LENGTH)?;
    let mut mac = <HmacSm3 as KeyInit>::new_from_slice(key).map_err(|_| CryptoError::Length)?;
    for part in parts {
        mac.update(part);
    }
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(())
}

/// `HMAC` of the bytes that `feed` passes on.
pub(super) fn hmac_fed(key: &[u8], feed: Feed<'_>, out: &mut [u8]) -> Result<(), CryptoError> {
    check_length(out, HASH_LENGTH)?;
    let mut mac = <HmacSm3 as KeyInit>::new_from_slice(key).map_err(|_| CryptoError::Length)?;
    feed(&mut |bytes| mac.update(bytes));
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(())
}

/// `HKDF-Extract` with SM3 (RFC 5869, Section 2.2; RFC 8998, Section 3.4).
pub(super) fn hkdf_extract(salt: &[u8], ikm: &[&[u8]], prk: &mut [u8]) -> Result<(), CryptoError> {
    check_length(prk, HASH_LENGTH)?;
    let mut extract = HkdfExtract::<Sm3>::new(Some(salt));
    for part in ikm {
        extract.input_ikm(part);
    }
    let (output, _) = extract.finalize();
    prk.copy_from_slice(&output);
    Ok(())
}

/// `HKDF-Expand` with SM3 (RFC 5869, Section 2.3).
pub(super) fn hkdf_expand(prk: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
    if out.len() > MAX_EXPAND_LENGTH {
        return Err(CryptoError::OutputTooLong);
    }
    let hkdf = Hkdf::<Sm3>::from_prk(prk).map_err(|_| CryptoError::Length)?;
    hkdf.expand_multi_info(info, out).map_err(|_| CryptoError::OutputTooLong)
}

/// SM4-GCM with a key of [`AEAD_KEY_LENGTH`] bytes.
fn cipher(key: &[u8]) -> Result<Sm4Gcm, CryptoError> {
    check_length(key, AEAD_KEY_LENGTH)?;
    <Sm4Gcm as AeadKeyInit>::new_from_slice(key).map_err(|_| CryptoError::Length)
}

/// `AEAD-Seal` in place: `buffer` holds the plaintext followed by the tag's bytes.
pub(super) fn aead_seal(key: &[u8], nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError> {
    check_length(nonce, AEAD_NONCE_LENGTH)?;
    let cipher = cipher(key)?;
    let plaintext_length = buffer.len().checked_sub(AEAD_TAG_LENGTH).ok_or(CryptoError::Length)?;
    let (text, tag_out) = buffer.split_at_mut(plaintext_length);
    let nonce = Nonce::<U12>::try_from(nonce).map_err(|_| CryptoError::Length)?;
    let tag: Tag = cipher.encrypt_inout_detached(&nonce, aad, text.into()).map_err(|_| CryptoError::Length)?;
    tag_out.copy_from_slice(&tag);
    Ok(())
}

/// `AEAD-Open` in place: the tag is checked before anything is decrypted, so a failure leaves
/// the ciphertext as it was.
pub(super) fn aead_open(key: &[u8], nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError> {
    check_length(nonce, AEAD_NONCE_LENGTH)?;
    let cipher = cipher(key)?;
    let ciphertext_length = buffer.len().checked_sub(AEAD_TAG_LENGTH).ok_or(CryptoError::Length)?;
    let (text, tag) = buffer.split_at_mut(ciphertext_length);
    let nonce = Nonce::<U12>::try_from(nonce).map_err(|_| CryptoError::Length)?;
    let tag = Tag::try_from(&*tag).map_err(|_| CryptoError::Length)?;
    cipher.decrypt_inout_detached(&nonce, aad, text.into(), &tag).map_err(|_| CryptoError::Open)
}

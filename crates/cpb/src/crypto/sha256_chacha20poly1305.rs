// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! SHA-256, HMAC-SHA256, HKDF-SHA256 and ChaCha20-Poly1305, which suites 0x0001, 0x0002 and 0x0003
//! share (format 4.3 to 4.5), from the `RustCrypto` crates. Each provider of those suites gives
//! these functions as its hash, HMAC, key derivation and authenticated encryption.

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20poly1305::aead::{AeadInOut, KeyInit as AeadKeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
use hmac::{Hmac, KeyInit, Mac};
use poly1305::Poly1305;
use poly1305::universal_hash::UniversalHash;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::aead_stream::{AeadStream, Engine, TAG_BLOCK};
use super::{CryptoError, Feed};

/// Bytes of SHA-256 output, Nh (format 4.2).
pub(super) const HASH_LENGTH: usize = 32;
/// Bytes of a ChaCha20-Poly1305 key, nonce and tag (RFC 8439, Section 2.8).
pub(super) const AEAD_KEY_LENGTH: usize = 32;
pub(super) const AEAD_NONCE_LENGTH: usize = 12;
pub(super) const AEAD_TAG_LENGTH: usize = 16;

type HmacSha256 = Hmac<Sha256>;

/// `len(slice) == expected`.
pub(super) const fn check_length(slice: &[u8], expected: usize) -> Result<(), CryptoError> {
    if slice.len() == expected { Ok(()) } else { Err(CryptoError::Length) }
}

/// SHA-256 of the concatenation of `parts`.
pub(super) fn sha256(parts: &[&[u8]]) -> [u8; HASH_LENGTH] {
    let mut digest = Sha256::new();
    for part in parts {
        digest.update(part);
    }
    digest.finalize().into()
}

/// `Hash` (format 4.9): writes Nh bytes into `out`.
pub(super) fn hash(parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
    check_length(out, HASH_LENGTH)?;
    out.copy_from_slice(&sha256(parts));
    Ok(())
}

/// `Hash` of the bytes that `feed` passes on (see [`SuiteCrypto::hash_fed`]).
///
/// [`SuiteCrypto::hash_fed`]: super::SuiteCrypto::hash_fed
pub(super) fn hash_fed(feed: Feed<'_>, out: &mut [u8]) -> Result<(), CryptoError> {
    check_length(out, HASH_LENGTH)?;
    let mut digest = Sha256::new();
    feed(&mut |bytes| digest.update(bytes));
    out.copy_from_slice(&digest.finalize());
    Ok(())
}

/// `HMAC` with SHA-256 (RFC 2104).
pub(super) fn hmac(key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
    check_length(out, HASH_LENGTH)?;
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).map_err(|_| CryptoError::Length)?;
    for part in parts {
        mac.update(part);
    }
    super::hmac_kdf::finish_into(mac, out)
}

/// `HMAC` with SHA-256 of the bytes that `feed` passes on (see [`SuiteCrypto::hmac_fed`]).
///
/// [`SuiteCrypto::hmac_fed`]: super::SuiteCrypto::hmac_fed
pub(super) fn hmac_fed(key: &[u8], feed: Feed<'_>, out: &mut [u8]) -> Result<(), CryptoError> {
    check_length(out, HASH_LENGTH)?;
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).map_err(|_| CryptoError::Length)?;
    feed(&mut |bytes| mac.update(bytes));
    super::hmac_kdf::finish_into(mac, out)
}

/// `HKDF-Extract` with SHA-256 (RFC 5869, Section 2.2).
pub(super) fn hkdf_extract(salt: &[u8], ikm: &[&[u8]], prk: &mut [u8]) -> Result<(), CryptoError> {
    check_length(prk, HASH_LENGTH)?;
    super::hmac_kdf::hkdf_extract::<HmacSha256>(salt, ikm, prk)
}

/// `HKDF-Expand` with SHA-256 (RFC 5869, Section 2.3).
pub(super) fn hkdf_expand(prk: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
    super::hmac_kdf::hkdf_expand::<HmacSha256>(prk, info, out)
}

/// `AEAD-Seal` with ChaCha20-Poly1305 (RFC 8439, Section 2.8), in place.
pub(super) fn aead_seal(key: &[u8], nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError> {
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

/// `AEAD-Open` with ChaCha20-Poly1305 (RFC 8439, Section 2.8), in place.
pub(super) fn aead_open(key: &[u8], nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError> {
    check_length(key, AEAD_KEY_LENGTH)?;
    check_length(nonce, AEAD_NONCE_LENGTH)?;
    let ciphertext_length = buffer.len().checked_sub(AEAD_TAG_LENGTH).ok_or(CryptoError::Length)?;
    let cipher = <ChaCha20Poly1305 as AeadKeyInit>::new_from_slice(key).map_err(|_| CryptoError::Length)?;
    let nonce = Nonce::try_from(nonce).map_err(|_| CryptoError::Length)?;
    let (ciphertext, tag) = buffer.split_at_mut(ciphertext_length);
    let tag = Tag::try_from(&*tag).map_err(|_| CryptoError::Length)?;
    cipher.decrypt_inout_detached(&nonce, aad, ciphertext.into(), &tag).map_err(|_| CryptoError::Open)
}

/// Bytes of a block of the key stream, the first of which is the key of Poly1305 (RFC 8439,
/// Sections 2.4 and 2.6).
const KEY_STREAM_BLOCK: usize = 64;
/// Bytes of each of the two lengths in the last block of the tag's input (RFC 8439, Section 2.8).
const LENGTH_FIELD: usize = 8;

/// ChaCha20-Poly1305 with one key and nonce, as an [`Engine`] of [`super::aead_stream`].
pub(super) struct Stream {
    key_stream: ChaCha20,
    mac: Poly1305,
}

impl Stream {
    /// ChaCha20-Poly1305 with `key` of 32 bytes and `nonce` of 12 bytes.
    pub(super) fn new(key: &[u8], nonce: &[u8]) -> Result<Self, CryptoError> {
        let mut key_stream = ChaCha20::new_from_slices(key, nonce).map_err(|_| CryptoError::Length)?;
        // The first block of the key stream gives the key of Poly1305; the text begins with the
        // next (RFC 8439, Section 2.8).
        let mut first = Zeroizing::new([0; KEY_STREAM_BLOCK]);
        key_stream.try_apply_keystream(&mut *first).map_err(|_| CryptoError::Length)?;
        let mac_key = first.get(..poly1305::KEY_SIZE).ok_or(CryptoError::Length)?;
        let mac = <Poly1305 as AeadKeyInit>::new_from_slice(mac_key).map_err(|_| CryptoError::Length)?;
        Ok(Self { key_stream, mac })
    }
}

impl Engine for Stream {
    fn apply_key_stream(&mut self, text: &mut [u8]) -> Result<(), CryptoError> {
        self.key_stream.try_apply_keystream(text).map_err(|_| CryptoError::Length)
    }

    fn take_blocks(&mut self, blocks: &[u8]) {
        self.mac.update_padded(blocks);
    }

    fn finish(&mut self, associated_length: u64, text_length: u64) -> Result<[u8; TAG_BLOCK], CryptoError> {
        let mut lengths = [0; TAG_BLOCK];
        for (field, length) in
            lengths.as_chunks_mut::<LENGTH_FIELD>().0.iter_mut().zip([associated_length, text_length])
        {
            *field = length.to_le_bytes();
        }
        self.mac.update_padded(&lengths);
        Ok(self.mac.clone().finalize().into())
    }
}

/// ChaCha20-Poly1305 over a text that comes in parts.
pub(super) fn aead_stream(key: &[u8], nonce: &[u8], aad: &[u8]) -> Result<AeadStream, CryptoError> {
    AeadStream::chacha20_poly1305(key, nonce, aad)
}

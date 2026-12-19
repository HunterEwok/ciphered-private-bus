// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! GOST R 34.11-2012 with a 256-bit output (Streebog-256), HMAC and HKDF over it, and Kuznyechik
//! in MGM with the keys of TLSTREE: the hash, key derivation and authenticated encryption of suite
//! 0x0005 (format 4.7).
//!
//! - Streebog is that of the `streebog` crate, Kuznyechik that of the `kuznyechik` crate; HMAC
//!   and HKDF are those of the `hmac` and `hkdf` crates over Streebog-256 (RFC 7836,
//!   Section 4.1.1), and MGM that of [`super::mgm`].
//! - `AEAD-Encrypt` and `AEAD-Decrypt` are those of RFC 9367, Section 4.1.1: MGM with a nonce
//!   whose first bit is cleared.
//! - The key of a packet is `TLSTREE(key, sequence_number)` with the constants of
//!   `TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S` (RFC 9367, Section 4.1.2).

use hkdf::{Hkdf, HkdfExtract};
use hmac::{Hmac, KeyInit, Mac};
use kuznyechik::Kuznyechik;
use kuznyechik::cipher::KeyInit as CipherKeyInit;
use streebog::{Digest, Streebog256};
use zeroize::Zeroizing;

use super::{CryptoError, Feed, mgm};

/// Bytes of Streebog-256 output, Nh (format 4.2).
pub(super) const HASH_LENGTH: usize = 32;
/// Bytes of a Kuznyechik key and of the nonce of MGM (format 4.2, 4.7).
pub(super) const AEAD_KEY_LENGTH: usize = 32;
pub(super) const AEAD_NONCE_LENGTH: usize = mgm::BLOCK_LENGTH;
/// The largest output of HKDF, 255 · `HashLen` (RFC 5869, Section 2.3).
const MAX_EXPAND_LENGTH: usize = 255 * HASH_LENGTH;

/// The masks `C_1`, `C_2` and `C_3` of `TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S`, and the labels
/// of the three levels of TLSTREE (RFC 9367, Section 4.1.2).
const TLSTREE_LEVELS: [(u64, &[u8]); 3] =
    [(0xFFFF_FFFF_E000_0000, b"level1"), (0xFFFF_FFFF_FFFF_0000, b"level2"), (0xFFFF_FFFF_FFFF_FFF8, b"level3")];
/// The bytes around label and seed in `KDF_GOSTR3411_2012_256` (RFC 7836, Section 4.5): a counter
/// of 1 before the label, a zero byte between label and seed, and the output length in bits, 256,
/// as two bytes after the seed.
const KDF_COUNTER: [u8; 1] = [0x01];
const KDF_SEPARATOR: [u8; 1] = [0x00];
const KDF_OUTPUT_BITS: [u8; 2] = [0x01, 0x00];

type HmacStreebog256 = Hmac<Streebog256>;

/// `len(slice) == expected`.
const fn check_length(slice: &[u8], expected: usize) -> Result<(), CryptoError> {
    if slice.len() == expected { Ok(()) } else { Err(CryptoError::Length) }
}

/// `Hash` (format 4.9): Streebog-256 of the concatenation of `parts`.
pub(super) fn hash(parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
    check_length(out, HASH_LENGTH)?;
    let mut digest = Streebog256::new();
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
    let mut digest = Streebog256::new();
    feed(&mut |bytes| digest.update(bytes));
    out.copy_from_slice(&digest.finalize());
    Ok(())
}

/// `HMAC_GOSTR3411_2012_256` (RFC 7836, Section 4.1.1), HMAC of RFC 2104 with Streebog-256.
pub(super) fn hmac(key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
    check_length(out, HASH_LENGTH)?;
    let mut mac = <HmacStreebog256 as KeyInit>::new_from_slice(key).map_err(|_| CryptoError::Length)?;
    for part in parts {
        mac.update(part);
    }
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(())
}

/// `HMAC` of the bytes that `feed` passes on.
pub(super) fn hmac_fed(key: &[u8], feed: Feed<'_>, out: &mut [u8]) -> Result<(), CryptoError> {
    check_length(out, HASH_LENGTH)?;
    let mut mac = <HmacStreebog256 as KeyInit>::new_from_slice(key).map_err(|_| CryptoError::Length)?;
    feed(&mut |bytes| mac.update(bytes));
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(())
}

/// `HKDF-Extract` with Streebog-256 (RFC 5869, Section 2.2).
pub(super) fn hkdf_extract(salt: &[u8], ikm: &[&[u8]], prk: &mut [u8]) -> Result<(), CryptoError> {
    check_length(prk, HASH_LENGTH)?;
    let mut extract = HkdfExtract::<Streebog256>::new(Some(salt));
    for part in ikm {
        extract.input_ikm(part);
    }
    let (output, _) = extract.finalize();
    prk.copy_from_slice(&output);
    Ok(())
}

/// `HKDF-Expand` with Streebog-256 (RFC 5869, Section 2.3).
pub(super) fn hkdf_expand(prk: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
    if out.len() > MAX_EXPAND_LENGTH {
        return Err(CryptoError::OutputTooLong);
    }
    let hkdf = Hkdf::<Streebog256>::from_prk(prk).map_err(|_| CryptoError::Length)?;
    hkdf.expand_multi_info(info, out).map_err(|_| CryptoError::OutputTooLong)
}

/// `KDF_GOSTR3411_2012_256(key, label, seed)` (RFC 7836, Section 4.5):
/// `HMAC_256(key, 0x01 | label | 0x00 | seed | 0x01 | 0x00)`.
pub(super) fn kdf_256(key: &[u8], label: &[u8], seed: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
    hmac(key, &[&KDF_COUNTER, label, &KDF_SEPARATOR, seed, &KDF_OUTPUT_BITS], out)
}

/// `TLSTREE(key, sequence_number)` (RFC 9367, Section 4.1.2): the key of MGM that seals and opens
/// the packet of `sequence_number`, the same for 8 packets in a row.
pub(super) fn record_key(key: &[u8], sequence_number: u64, out: &mut [u8]) -> Result<(), CryptoError> {
    check_length(key, AEAD_KEY_LENGTH)?;
    check_length(out, AEAD_KEY_LENGTH)?;
    let mut level_key = Zeroizing::new([0; AEAD_KEY_LENGTH]);
    level_key.copy_from_slice(key);
    for (mask, label) in TLSTREE_LEVELS {
        let mut next = Zeroizing::new([0; AEAD_KEY_LENGTH]);
        kdf_256(&*level_key, label, &(sequence_number & mask).to_be_bytes(), &mut *next)?;
        *level_key = *next;
    }
    out.copy_from_slice(&*level_key);
    Ok(())
}

/// Kuznyechik with a key of [`AEAD_KEY_LENGTH`] bytes.
fn cipher(key: &[u8]) -> Result<Kuznyechik, CryptoError> {
    check_length(key, AEAD_KEY_LENGTH)?;
    <Kuznyechik as CipherKeyInit>::new_from_slice(key).map_err(|_| CryptoError::Length)
}

/// `AEAD-Encrypt` of RFC 9367, Section 4.1.1, in place: MGM with Kuznyechik.
pub(super) fn aead_seal(key: &[u8], nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError> {
    check_length(nonce, AEAD_NONCE_LENGTH)?;
    mgm::seal(&cipher(key)?, nonce, aad, buffer)
}

/// `AEAD-Decrypt` of RFC 9367, Section 4.1.1, in place.
pub(super) fn aead_open(key: &[u8], nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError> {
    check_length(nonce, AEAD_NONCE_LENGTH)?;
    mgm::open(&cipher(key)?, nonce, aad, buffer)
}

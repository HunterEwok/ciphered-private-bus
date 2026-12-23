// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The labeled extraction and expansion of DHKEM (RFC 9180, Section 4), which the key
//! encapsulations of the suites 0x0001, 0x0005 and 0x0006 share (format 4.3, 4.7, 4.8), over the
//! HKDF of the suite.

use super::{CryptoError, SuiteCrypto};

/// `"HPKE-v1"`, the prefix of every labeled input (RFC 9180, Section 4).
const VERSION_LABEL: &[u8] = b"HPKE-v1";
/// The start of the suite identifier of a KEM (RFC 9180, Section 4.1).
const KEM_PREFIX: &[u8] = b"KEM";

/// Bytes of `I2OSP(L, 2)` in a labeled expansion.
const LENGTH_BYTES: usize = 2;
/// Bytes of the suite identifier of a KEM: `"KEM"` and `kem_id`.
pub(super) const KEM_SUITE_ID_LENGTH: usize = 5;

/// The suite identifier of a KEM, `concat("KEM", I2OSP(kem_id, 2))` (RFC 9180, Section 4.1).
pub(super) fn kem_suite_id(kem: u16) -> [u8; KEM_SUITE_ID_LENGTH] {
    let mut id = [0; KEM_SUITE_ID_LENGTH];
    let (prefix, value) = id.split_at_mut(KEM_PREFIX.len());
    prefix.copy_from_slice(KEM_PREFIX);
    value.copy_from_slice(&kem.to_be_bytes());
    id
}

/// `LabeledExtract("", label, ikm)` (RFC 9180, Section 4): DHKEM extracts with an empty salt.
///
/// # Errors
///
/// As [`SuiteCrypto::hkdf_extract`].
pub(super) fn labeled_extract(
    crypto: &dyn SuiteCrypto,
    suite_id: &[u8],
    label: &[u8],
    ikm: &[u8],
    prk: &mut [u8],
) -> Result<(), CryptoError> {
    crypto.hkdf_extract(&[], &[VERSION_LABEL, suite_id, label, ikm], prk)
}

/// `LabeledExpand(prk, label, info, L)` (RFC 9180, Section 4), L being the length of `out` and
/// `info` given in two parts.
///
/// # Errors
///
/// [`CryptoError::OutputTooLong`] if L does not fit two bytes, otherwise as
/// [`SuiteCrypto::hkdf_expand`].
pub(super) fn labeled_expand(
    crypto: &dyn SuiteCrypto,
    suite_id: &[u8],
    prk: &[u8],
    label: &[u8],
    info: [&[u8]; 2],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let length: [u8; LENGTH_BYTES] = u16::try_from(out.len()).map_err(|_| CryptoError::OutputTooLong)?.to_be_bytes();
    let [first, second] = info;
    crypto.hkdf_expand(prk, &[&length, VERSION_LABEL, suite_id, label, first, second], out)
}

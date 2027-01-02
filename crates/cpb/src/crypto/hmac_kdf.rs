// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! HMAC (RFC 2104) and HKDF (RFC 5869) over the HMAC of a suite, written so that each output goes
//! straight into the buffer of its caller and each block of HKDF-Expand lies in a buffer erased
//! before the function returns. The HMAC states erase themselves when dropped (format 15).

use hmac::digest::{FixedOutput, Output};
use hmac::{KeyInit, Mac};
use zeroize::Zeroize;

use super::CryptoError;

/// The most blocks of HKDF-Expand: its counter is one byte (RFC 5869, Section 2.3).
const MAX_EXPAND_BLOCKS: u8 = u8::MAX;

/// Ends `mac` into `out` of the length of its output.
pub(super) fn finish_into<M: Mac + FixedOutput>(mac: M, out: &mut [u8]) -> Result<(), CryptoError> {
    let out = <&mut Output<M>>::try_from(out).map_err(|_| CryptoError::Length)?;
    FixedOutput::finalize_into(mac, out);
    Ok(())
}

/// `HMAC(key, parts...)` into `out` of the length of its output.
pub(super) fn hmac_into<M: Mac + KeyInit + FixedOutput>(
    key: &[u8],
    parts: &[&[u8]],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    #[cfg(test)]
    crate::stack::unit_watch::work_with_secret();
    let mut mac = <M as KeyInit>::new_from_slice(key).map_err(|_| CryptoError::Length)?;
    for part in parts {
        Mac::update(&mut mac, part);
    }
    finish_into(mac, out)
}

/// `HKDF-Extract(salt, IKM)` into `prk` (RFC 5869, Section 2.2): HMAC keyed with the salt.
pub(super) fn hkdf_extract<M: Mac + KeyInit + FixedOutput>(
    salt: &[u8],
    ikm: &[&[u8]],
    prk: &mut [u8],
) -> Result<(), CryptoError> {
    #[cfg(test)]
    crate::stack::unit_watch::work_with_secret();
    hmac_into::<M>(salt, ikm, prk)
}

/// `HKDF-Expand(PRK, info, L)` into `out` of `L` bytes (RFC 5869, Section 2.3); `info` is the
/// concatenation of its parts.
///
/// # Errors
///
/// [`CryptoError::Length`] for a `prk` shorter than the output of the hash,
/// [`CryptoError::OutputTooLong`] past 255 blocks.
pub(super) fn hkdf_expand<M: Mac + KeyInit + FixedOutput>(
    prk: &[u8],
    info: &[&[u8]],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let mut block = Output::<M>::default();
    let hash_length = block.len();
    if prk.len() < hash_length {
        return Err(CryptoError::Length);
    }
    let most = hash_length.checked_mul(usize::from(MAX_EXPAND_BLOCKS)).ok_or(CryptoError::OutputTooLong)?;
    if out.len() > most {
        return Err(CryptoError::OutputTooLong);
    }
    let expanded = expand_blocks::<M>(prk, info, out, &mut block);
    block.as_mut_slice().zeroize();
    expanded
}

/// The blocks `T(1) | T(2) | ...` of HKDF-Expand into `out`, each made in `block`.
fn expand_blocks<M: Mac + KeyInit + FixedOutput>(
    prk: &[u8],
    info: &[&[u8]],
    out: &mut [u8],
    block: &mut Output<M>,
) -> Result<(), CryptoError> {
    #[cfg(test)]
    crate::stack::unit_watch::work_with_secret();
    let hash_length = block.len();
    let mut previous_length = 0;
    for (counter, chunk) in (1..=MAX_EXPAND_BLOCKS).zip(out.chunks_mut(hash_length)) {
        // Taken apart where it is made: a conversion of the error would move the keyed state.
        let Ok(mut mac) = <M as KeyInit>::new_from_slice(prk) else { return Err(CryptoError::Length) };
        Mac::update(&mut mac, block.get(..previous_length).ok_or(CryptoError::Length)?);
        for part in info {
            Mac::update(&mut mac, part);
        }
        Mac::update(&mut mac, &[counter]);
        FixedOutput::finalize_into(mac, block);
        chunk.copy_from_slice(block.get(..chunk.len()).ok_or(CryptoError::Length)?);
        previous_length = hash_length;
    }
    Ok(())
}

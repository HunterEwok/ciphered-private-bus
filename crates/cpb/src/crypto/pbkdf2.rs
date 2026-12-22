// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! PBKDF2 (RFC 8018, Section 5.2) over the HMAC of a cipher suite: what a short bootstrapping code
//! is stretched with (format 8.6).
//!
//! The keyed state of HMAC is made once and copied for each iteration, so an iteration costs two
//! compressions of the hash beside those of its input. Every block lies in a buffer that is erased
//! before the function returns; the states of HMAC erase themselves when dropped.

use core::num::NonZeroU32;

use hmac::digest::{FixedOutput, Output};
use hmac::{KeyInit, Mac};
use zeroize::Zeroize;

use super::CryptoError;

/// `DK = PBKDF2(P, S, c, dkLen)` into `out` of `dkLen` bytes (RFC 8018, Section 5.2), `P` being
/// `password`, `S` being `salt` and `c` being `iterations`.
///
/// # Errors
///
/// [`CryptoError::OutputTooLong`] past `2^32 - 1` blocks.
pub(super) fn pbkdf2<M: Mac + KeyInit + FixedOutput + Clone>(
    password: &[u8],
    salt: &[u8],
    iterations: NonZeroU32,
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let keyed = <M as KeyInit>::new_from_slice(password).map_err(|_| CryptoError::Length)?;
    let (mut value, mut sum) = (Erased::<M>::new(), Erased::<M>::new());
    let block_length = value.0.len();
    let mut index: u32 = 0;
    for chunk in out.chunks_mut(block_length) {
        // Blocks are numbered from 1.
        index = index.checked_add(1).ok_or(CryptoError::OutputTooLong)?;
        block(&keyed, salt, iterations, index, &mut value.0, &mut sum.0);
        for (byte, summed) in chunk.iter_mut().zip(sum.0.iter()) {
            *byte = *summed;
        }
    }
    Ok(())
}

/// A block of the function that is erased when dropped, also when an error ends the function.
struct Erased<M: Mac + FixedOutput>(Output<M>);

impl<M: Mac + FixedOutput> Erased<M> {
    fn new() -> Self {
        Self(Output::<M>::default())
    }
}

impl<M: Mac + FixedOutput> Drop for Erased<M> {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

/// `T_i = F(P, S, c, i)`, the exclusive-or of `U_1` to `U_c`, into `sum`; `value` holds each `U`.
fn block<M: Mac + FixedOutput + Clone>(
    keyed: &M,
    salt: &[u8],
    iterations: NonZeroU32,
    index: u32,
    value: &mut Output<M>,
    sum: &mut Output<M>,
) {
    let mut first = keyed.clone();
    Mac::update(&mut first, salt);
    Mac::update(&mut first, &index.to_be_bytes());
    FixedOutput::finalize_into(first, value);
    sum.copy_from_slice(value);
    // `U_1` is made above.
    for _ in 1..iterations.get() {
        let mut next = keyed.clone();
        Mac::update(&mut next, value);
        FixedOutput::finalize_into(next, value);
        for (summed, byte) in sum.iter_mut().zip(value.iter()) {
            *summed ^= *byte;
        }
    }
}

#[cfg(test)]
mod tests;

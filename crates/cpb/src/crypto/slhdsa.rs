// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! SLH-DSA-SHA2-192s (FIPS 205), the owner signature of suite 0x0002 (format 4.4), from the
//! `slh-dsa` crate, in its pure form with an empty context string.
//!
//! - The private key is `SK.seed || SK.prf || PK.seed || PK.root`, 4n = 96 bytes (FIPS 205,
//!   Section 9.1), so that a signature does not compute the root of the top tree again.
//! - A key pair is made from 3n = 72 bytes of the generator: `SK.seed`, `SK.prf` and `PK.seed`
//!   of `slh_keygen_internal` (FIPS 205, Algorithms 18 and 21).
//! - A signature is hedged: `opt_rand` is n = 24 bytes from the generator of the core (FIPS 205,
//!   Algorithm 22 and Section 9.2).
//! - The message is `M' = 0 || 0 || M` (FIPS 205, Algorithm 22, with an empty context).

#[cfg(any(test, feature = "key-in-library"))]
use slh_dsa::SigningKey;
use slh_dsa::{Sha2_192s, Signature, VerifyingKey};

#[cfg(any(test, feature = "key-in-library"))]
use super::write_exact;
use super::{CryptoError, MAX_SIGNED_PARTS, check_signed_parts};

/// n of SLH-DSA-SHA2-192s, bytes of each seed and of the root (FIPS 205, Section 11, Table 2).
const SECURITY_LENGTH: usize = 24;
/// Bytes of the private key, 4n (FIPS 205, Section 9.1).
pub(super) const PRIVATE_KEY_LENGTH: usize = 4 * SECURITY_LENGTH;
/// Bytes a key pair is made from: three seeds of n bytes (FIPS 205, Algorithm 21).
pub(super) const CANDIDATE_LENGTH: usize = 3 * SECURITY_LENGTH;
/// Bytes of `opt_rand` (FIPS 205, Algorithm 22).
pub(super) const RANDOMNESS_LENGTH: usize = SECURITY_LENGTH;
/// The longest context string (FIPS 205, Algorithm 22).
const MAX_CONTEXT_LENGTH: usize = 255;

/// The parameter set.
type Parameters = Sha2_192s;

/// Writes `M'` before the message: `0 || len(ctx) || ctx || M` (FIPS 205, Algorithm 22), in parts.
fn with_prefix<'a, R>(
    context: &'a [u8],
    message: &[&'a [u8]],
    use_parts: impl FnOnce(&[&[u8]]) -> R,
) -> Result<R, CryptoError> {
    /// The domain separator of the pure form (FIPS 205, Algorithm 22, step 8).
    const PURE: u8 = 0;
    /// Parts of `M'` before the message: the domain separator and length, then the context.
    const PREFIX_PARTS: usize = 2;
    check_signed_parts(message)?;
    if context.len() > MAX_CONTEXT_LENGTH {
        return Err(CryptoError::Length);
    }
    let length = u8::try_from(context.len()).map_err(|_| CryptoError::Length)?;
    let head = [PURE, length];
    let mut parts: [&[u8]; PREFIX_PARTS + MAX_SIGNED_PARTS] = [&[]; PREFIX_PARTS + MAX_SIGNED_PARTS];
    let (prefix, rest) = parts.split_at_mut(PREFIX_PARTS);
    prefix.copy_from_slice(&[&head[..], context]);
    for (slot, part) in rest.iter_mut().zip(message) {
        *slot = part;
    }
    let count = PREFIX_PARTS.checked_add(message.len()).ok_or(CryptoError::Length)?;
    let used = parts.get(..count).ok_or(CryptoError::Length)?;
    Ok(use_parts(used))
}

/// The key pair of three seeds (FIPS 205, Algorithm 21 through `slh_keygen_internal`).
#[cfg(any(test, feature = "key-in-library"))]
pub(super) fn key_pair(candidate: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
    if candidate.len() != CANDIDATE_LENGTH || private.len() != PRIVATE_KEY_LENGTH {
        return Err(CryptoError::Length);
    }
    let (secret_seed, rest) = candidate.split_at(SECURITY_LENGTH);
    let (secret_prf, public_seed) = rest.split_at(SECURITY_LENGTH);
    let key = SigningKey::<Parameters>::slh_keygen_internal(secret_seed, secret_prf, public_seed);
    write_exact(public, &key.as_ref().to_bytes())?;
    let bytes = zeroize::Zeroizing::new(key.to_bytes());
    write_exact(private, &bytes)
}

/// A hedged signature under the context `context` (FIPS 205, Algorithm 22); the suite gives an
/// empty context, the vectors of FIPS 205 others.
#[cfg(any(test, feature = "key-in-library"))]
pub(super) fn sign_with_context(
    private: &[u8],
    message: &[&[u8]],
    context: &[u8],
    randomness: &[u8],
    signature: &mut [u8],
) -> Result<(), CryptoError> {
    if randomness.len() != RANDOMNESS_LENGTH || private.len() != PRIVATE_KEY_LENGTH {
        return Err(CryptoError::Length);
    }
    let key = SigningKey::<Parameters>::try_from(private).map_err(|_| CryptoError::Encoding)?;
    let value = with_prefix(context, message, |parts| key.slh_sign_internal(parts, Some(randomness)))?;
    write_exact(signature, &value.to_bytes())
}

/// `slh_sign` with an empty context (format 4.4).
#[cfg(any(test, feature = "key-in-library"))]
pub(super) fn sign(
    private: &[u8],
    message: &[&[u8]],
    randomness: &[u8],
    signature: &mut [u8],
) -> Result<(), CryptoError> {
    sign_with_context(private, message, &[], randomness, signature)
}

/// `slh_verify` under the context `context` (FIPS 205, Algorithm 24).
pub(super) fn verify_with_context(
    public: &[u8],
    message: &[&[u8]],
    context: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let key = VerifyingKey::<Parameters>::try_from(public).map_err(|_| CryptoError::Encoding)?;
    let value = Signature::<Parameters>::try_from(signature).map_err(|_| CryptoError::Encoding)?;
    with_prefix(context, message, |parts| key.slh_verify_internal(parts, &value))?.map_err(|_| CryptoError::Verify)
}

/// `slh_verify` with an empty context (format 4.4). It is not inlined: the signature it holds would
/// take its place on the stack in every caller, also while that checks a signature of another
/// algorithm.
#[inline(never)]
pub(super) fn verify(public: &[u8], message: &[&[u8]], signature: &[u8]) -> Result<(), CryptoError> {
    verify_with_context(public, message, &[], signature)
}

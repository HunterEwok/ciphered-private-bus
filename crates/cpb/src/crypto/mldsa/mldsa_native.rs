// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! ML-DSA from the C library mldsa-native, compiled for little memory (crate `cpb-mldsa-native`).
//!
//! The library takes the message representative mu, which is made here, so that the message stays in
//! its parts and is not copied. The expanded private key is made from the seed for each signature and
//! erased after it; the library erases its own memory. Each part of a signature is a function of its
//! own that is never inlined: its memory is free again before the next part begins.

#[cfg(any(test, feature = "key-in-library"))]
use cpb_mldsa_native::Error;
use cpb_mldsa_native::REPRESENTATIVE_LENGTH;
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use zeroize::Zeroize;
#[cfg(any(test, feature = "key-in-library"))]
use zeroize::Zeroizing;

#[cfg(any(test, feature = "key-in-library"))]
use super::super::write_exact;
use super::super::{CryptoError, check_signed_parts};
#[cfg(any(test, feature = "key-in-library"))]
use super::{RANDOMNESS_LENGTH, SEED_LENGTH};

#[cfg(feature = "suite-0x0002")]
pub(in crate::crypto) use cpb_mldsa_native::MlDsa44;
#[cfg(feature = "suite-0x0003")]
pub(in crate::crypto) use cpb_mldsa_native::MlDsa65;
#[cfg(any(feature = "suite-0x0003", feature = "suite-0x0004"))]
pub(in crate::crypto) use cpb_mldsa_native::MlDsa87;

/// A parameter set of ML-DSA whose private key can be erased.
pub(in crate::crypto) trait ParameterSet:
    cpb_mldsa_native::ParameterSet<PrivateKey: Zeroize>
{
}

impl<P: cpb_mldsa_native::ParameterSet<PrivateKey: Zeroize>> ParameterSet for P {}

/// Bytes of tr, the hash of a public key (FIPS 204, Algorithm 6, line 9).
const PUBLIC_KEY_HASH_LENGTH: usize = 64;
/// Where tr stands in an encoded private key: after rho and K, 32 bytes each (FIPS 204, Algorithm 24).
#[cfg(any(test, feature = "key-in-library"))]
const PUBLIC_KEY_HASH_OFFSET: usize = 64;
/// The domain separator of the pure form (FIPS 204, Algorithm 2, line 10).
const PURE: u8 = 0;

/// The message representative mu = H(tr || M', 64) of `message` under the context `context`, where
/// M' = 0 || len(ctx) || ctx || M (FIPS 204, Algorithm 2, line 10, and Algorithm 7, line 6). A context
/// longer than 255 bytes is refused.
#[inline(never)]
fn representative(
    public_key_hash: &[u8; PUBLIC_KEY_HASH_LENGTH],
    message: &[&[u8]],
    context: &[u8],
) -> Result<[u8; REPRESENTATIVE_LENGTH], CryptoError> {
    let context_length = u8::try_from(context.len()).map_err(|_| CryptoError::Length)?;
    let mut hash = Shake256::default();
    hash.update(public_key_hash);
    hash.update(&[PURE, context_length]);
    hash.update(context);
    for part in message {
        hash.update(part);
    }
    let mut mu = [0; REPRESENTATIVE_LENGTH];
    hash.finalize_xof().read(&mut mu);
    Ok(mu)
}

/// Why a signature or a key was not made: a slice of a wrong length, or no signature found.
#[cfg(any(test, feature = "key-in-library"))]
const fn not_made(error: Error) -> CryptoError {
    match error {
        Error::Length => CryptoError::Length,
        Error::Library(_) => CryptoError::Sign,
    }
}

/// The key pair of `seed` (FIPS 204, Algorithm 6): the seed is the private key.
#[cfg(any(test, feature = "key-in-library"))]
#[inline(never)]
pub(in crate::crypto) fn key_pair<P: ParameterSet>(
    seed: &[u8],
    private: &mut [u8],
    public: &mut [u8],
) -> Result<(), CryptoError> {
    let seed = <&[u8; SEED_LENGTH]>::try_from(seed).map_err(|_| CryptoError::Length)?;
    let mut expanded = Zeroizing::new(P::EMPTY_PRIVATE_KEY);
    P::key_pair(seed, &mut expanded, public).map_err(not_made)?;
    write_exact(private, seed)
}

/// A hedged signature of `message` under the context `context` (FIPS 204, Algorithm 2) with the
/// encoded expanded key `encoded`.
#[cfg(any(test, feature = "key-in-library"))]
pub(in crate::crypto) fn sign_with_encoded_key<P: ParameterSet>(
    encoded: &[u8],
    message: &[&[u8]],
    context: &[u8],
    randomness: &[u8],
    signature: &mut [u8],
) -> Result<(), CryptoError> {
    check_signed_parts(message)?;
    let randomness = <&[u8; RANDOMNESS_LENGTH]>::try_from(randomness).map_err(|_| CryptoError::Length)?;
    let public_key_hash = encoded
        .get(PUBLIC_KEY_HASH_OFFSET..)
        .and_then(<[u8]>::first_chunk::<PUBLIC_KEY_HASH_LENGTH>)
        .ok_or(CryptoError::Length)?;
    let mu = representative(public_key_hash, message, context)?;
    P::sign(encoded, &mu, randomness, signature).map_err(not_made)
}

/// A hedged signature of `message` under the context `context` with the key of a seed; the suites
/// give an empty context, the vectors of FIPS 204 others.
#[cfg(any(test, feature = "key-in-library"))]
pub(in crate::crypto) fn sign_with_context<P: ParameterSet>(
    seed: &[u8],
    message: &[&[u8]],
    context: &[u8],
    randomness: &[u8],
    signature: &mut [u8],
) -> Result<(), CryptoError> {
    let seed = <&[u8; SEED_LENGTH]>::try_from(seed).map_err(|_| CryptoError::Length)?;
    let mut expanded = Zeroizing::new(P::EMPTY_PRIVATE_KEY);
    P::private_key(seed, &mut expanded).map_err(not_made)?;
    sign_with_encoded_key::<P>(AsRef::as_ref(&*expanded), message, context, randomness, signature)
}

/// `ML-DSA.Verify` of `message` under the context `context` (FIPS 204, Algorithm 3).
pub(in crate::crypto) fn verify_with_context<P: ParameterSet>(
    public: &[u8],
    message: &[&[u8]],
    context: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    check_signed_parts(message)?;
    if public.len() != P::PUBLIC_KEY_LENGTH || signature.len() != P::SIGNATURE_LENGTH {
        return Err(CryptoError::Encoding);
    }
    let mu = representative(&public_key_hash(public), message, context).map_err(|_| CryptoError::Verify)?;
    P::verify(public, &mu, signature).map_err(|_| CryptoError::Verify)
}

/// tr of an encoded public key (FIPS 204, Algorithm 8, line 6).
#[inline(never)]
fn public_key_hash(public: &[u8]) -> [u8; PUBLIC_KEY_HASH_LENGTH] {
    let mut hash = Shake256::default();
    hash.update(public);
    let mut out = [0; PUBLIC_KEY_HASH_LENGTH];
    hash.finalize_xof().read(&mut out);
    out
}

#[cfg(test)]
mod tests;

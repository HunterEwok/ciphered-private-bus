// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! ML-DSA (FIPS 204) for the suites that sign with it (format 4.4 to 4.6), from the `ml-dsa`
//! crate, in its pure form with an empty context string (format 4.4).
//!
//! - The private key is the 32-byte seed xi of `ML-DSA.KeyGen_internal` (FIPS 204, Algorithm 6),
//!   from which the signing key is expanded for each signature; the seed is the private key form
//!   FIPS 204, Section 3.6.3, allows to keep in place of the expanded key.
//! - A signature is hedged: `rnd` is 32 bytes from the generator of the core (FIPS 204,
//!   Algorithm 2 and Section 3.4).
//! - The message is `M' = 0 || 0 || M` (FIPS 204, Algorithm 2, with an empty context), given to
//!   the hash that makes mu part by part, so that no part is copied.
//!
//! The crate keeps its keys on the stack: the matrix A of an expanded key of ML-DSA-87 alone takes
//! 57344 bytes. So every part of a signature that needs much memory for itself is a function of its
//! own that is never inlined: its memory is free again before the next part begins, and the
//! parameter set that is not used takes none. The same holds for the parts of a verification.

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsaParams, Signature, VerifyingKey};
#[cfg(any(test, feature = "key-in-library"))]
use ml_dsa::{ExpandedSigningKey, Seed, SigningKey};
use shake::Update;
#[cfg(any(test, feature = "key-in-library"))]
use zeroize::Zeroizing;

#[cfg(any(test, feature = "key-in-library"))]
use super::one_shot_random::OneShotRandom;
#[cfg(any(test, feature = "key-in-library"))]
use super::write_exact;
use super::{CryptoError, check_signed_parts};

/// Bytes of the seed xi (FIPS 204, Algorithm 1).
pub(super) const SEED_LENGTH: usize = 32;
/// Bytes of `rnd` (FIPS 204, Algorithm 2).
pub(super) const RANDOMNESS_LENGTH: usize = 32;
/// The context string of every signature of the bus: empty (format 4.4).
const EMPTY_CONTEXT: &[u8] = &[];
/// Bytes of the message representative mu (FIPS 204, Algorithm 7).
#[cfg(any(test, feature = "key-in-library"))]
const REPRESENTATIVE_LENGTH: usize = 64;

/// The seed of `bytes`; this copy is erased when it is dropped.
#[cfg(any(test, feature = "key-in-library"))]
fn seed_of(bytes: &[u8]) -> Result<Zeroizing<Seed>, CryptoError> {
    Seed::try_from(bytes).map(Zeroizing::new).map_err(|_| CryptoError::Length)
}

/// The signing key of a seed, written to its place in the caller: every seed is a key.
#[cfg(any(test, feature = "key-in-library"))]
#[inline(never)]
fn signing_key<P: MlDsaParams>(seed: &Seed) -> SigningKey<P> {
    SigningKey::from_seed(seed)
}

/// Writes the public key of `key` into `public`.
#[cfg(any(test, feature = "key-in-library"))]
#[inline(never)]
fn write_public_key<P: MlDsaParams>(key: &ExpandedSigningKey<P>, public: &mut [u8]) -> Result<(), CryptoError> {
    write_exact(public, &key.verifying_key().encode())
}

/// The key pair of `seed` (FIPS 204, Algorithm 6): the seed is the private key.
#[cfg(any(test, feature = "key-in-library"))]
#[inline(never)]
pub(super) fn key_pair<P: MlDsaParams>(seed: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
    let copy = seed_of(seed)?;
    let key = signing_key::<P>(&copy);
    write_public_key(key.expanded_key(), public)?;
    write_exact(private, seed)
}

/// The message representative mu of `message` under the context `context` (FIPS 204, Algorithm 7).
#[cfg(any(test, feature = "key-in-library"))]
#[inline(never)]
fn representative<P: MlDsaParams>(
    key: &ExpandedSigningKey<P>,
    message: &[&[u8]],
    context: &[u8],
) -> Result<[u8; REPRESENTATIVE_LENGTH], CryptoError> {
    key.verifying_key()
        .compute_mu(
            |hash| {
                for part in message {
                    hash.update(part);
                }
                Ok(())
            },
            context,
        )
        .map(Into::into)
        .map_err(|_| CryptoError::Length)
}

/// A hedged signature of the representative `mu` (FIPS 204, Algorithm 7). It is not inlined, so
/// that the memory of its loop is not in use yet while the representative is made.
#[cfg(any(test, feature = "key-in-library"))]
#[inline(never)]
fn sign_representative<P: MlDsaParams>(
    key: &ExpandedSigningKey<P>,
    mu: &[u8; REPRESENTATIVE_LENGTH],
    randomness: &[u8],
    signature: &mut [u8],
) -> Result<(), CryptoError> {
    let value =
        key.sign_mu_randomized(mu.into(), &mut OneShotRandom::new(randomness)).map_err(|_| CryptoError::Sign)?;
    write_exact(signature, &value.encode())
}

/// A hedged signature of `message` under the context `context` (FIPS 204, Algorithm 2) with an
/// expanded signing key.
#[cfg(any(test, feature = "key-in-library"))]
pub(super) fn sign_with_key<P: MlDsaParams>(
    key: &ExpandedSigningKey<P>,
    message: &[&[u8]],
    context: &[u8],
    randomness: &[u8],
    signature: &mut [u8],
) -> Result<(), CryptoError> {
    check_signed_parts(message)?;
    if randomness.len() != RANDOMNESS_LENGTH {
        return Err(CryptoError::Length);
    }
    let mu = representative(key, message, context)?;
    sign_representative(key, &mu, randomness, signature)
}

/// A hedged signature of `message` under the context `context` with the key of a seed; the suites
/// give an empty context, the vectors of FIPS 204 others.
#[cfg(any(test, feature = "key-in-library"))]
pub(super) fn sign_with_context<P: MlDsaParams>(
    seed: &[u8],
    message: &[&[u8]],
    context: &[u8],
    randomness: &[u8],
    signature: &mut [u8],
) -> Result<(), CryptoError> {
    // The only refusal is of the length of the seed.
    let copy = seed_of(seed)?;
    let key = signing_key::<P>(&copy);
    sign_with_key(key.expanded_key(), message, context, randomness, signature)
}

/// `ML-DSA.Sign` with an empty context (format 4.4).
#[cfg(any(test, feature = "key-in-library"))]
#[inline(never)]
pub(super) fn sign<P: MlDsaParams>(
    seed: &[u8],
    message: &[&[u8]],
    randomness: &[u8],
    signature: &mut [u8],
) -> Result<(), CryptoError> {
    sign_with_context::<P>(seed, message, EMPTY_CONTEXT, randomness, signature)
}

/// The public key of its encoding with the matrix A expanded, written to its place in the caller:
/// every encoding is a key. It is not inlined, so that the memory the expansion takes is free again
/// before the signature is checked.
#[inline(never)]
fn verifying_key<P: MlDsaParams>(encoded: &EncodedVerifyingKey<P>) -> VerifyingKey<P> {
    VerifyingKey::decode(encoded)
}

/// Checks a signature with an expanded public key. It is not inlined, so that its memory is not in
/// use yet while the key is expanded.
#[inline(never)]
fn verify_with_key<P: MlDsaParams>(
    key: &VerifyingKey<P>,
    message: &[&[u8]],
    context: &[u8],
    encoded: &EncodedSignature<P>,
) -> Result<(), CryptoError> {
    // A signature whose hint or response is malformed is one that does not verify (FIPS 204,
    // Algorithm 8, step 1 to 4).
    let value = Signature::<P>::decode(encoded).ok_or(CryptoError::Verify)?;
    let mu = key
        .compute_mu(
            |hash| {
                for part in message {
                    hash.update(part);
                }
                Ok(())
            },
            context,
        )
        .map_err(|_| CryptoError::Verify)?;
    if key.verify_mu(&mu, &value) { Ok(()) } else { Err(CryptoError::Verify) }
}

/// `ML-DSA.Verify` of `message` under the context `context` (FIPS 204, Algorithm 3).
pub(super) fn verify_with_context<P: MlDsaParams>(
    public: &[u8],
    message: &[&[u8]],
    context: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    check_signed_parts(message)?;
    let encoded_key = <&EncodedVerifyingKey<P>>::try_from(public).map_err(|_| CryptoError::Encoding)?;
    let encoded_signature = <&EncodedSignature<P>>::try_from(signature).map_err(|_| CryptoError::Encoding)?;
    let key = verifying_key::<P>(encoded_key);
    verify_with_key(&key, message, context, encoded_signature)
}

/// `ML-DSA.Verify` with an empty context (format 4.4).
#[inline(never)]
pub(super) fn verify<P: MlDsaParams>(public: &[u8], message: &[&[u8]], signature: &[u8]) -> Result<(), CryptoError> {
    verify_with_context::<P>(public, message, EMPTY_CONTEXT, signature)
}

#[cfg(test)]
mod tests;

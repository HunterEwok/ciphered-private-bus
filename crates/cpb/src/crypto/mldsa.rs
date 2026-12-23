// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! ML-DSA (FIPS 204) for the suites that sign with it (format 4.4 to 4.6), in its pure form with an
//! empty context string (format 4.4).
//!
//! - The private key is the 32-byte seed xi of `ML-DSA.KeyGen_internal` (FIPS 204, Algorithm 6),
//!   from which the signing key is expanded for each signature; the seed is the private key form
//!   FIPS 204, Section 3.6.3, allows to keep in place of the expanded key.
//! - A signature is hedged: `rnd` is 32 bytes from the generator of the core (FIPS 204,
//!   Algorithm 2 and Section 3.4).
//! - The message is `M' = 0 || 0 || M` (FIPS 204, Algorithm 2, with an empty context), given to
//!   the hash that makes mu part by part, so that no part is copied.
//!
//! The algorithm itself is in one of two modules with the same functions, and every build has one of
//! them: `rustcrypto`, from the crate `ml-dsa`, or `mldsa_native`, from the C library mldsa-native, in a
//! build with `--cfg cpb_mldsa_backend="mldsa_native"` (`crates/cpb/README.md`). The suites name only
//! what is here.

use super::CryptoError;

#[cfg(cpb_mldsa_backend = "mldsa_native")]
mod mldsa_native;
#[cfg(not(cpb_mldsa_backend = "mldsa_native"))]
mod rustcrypto;

#[cfg(cpb_mldsa_backend = "mldsa_native")]
use mldsa_native as backend;
#[cfg(not(cpb_mldsa_backend = "mldsa_native"))]
use rustcrypto as backend;

#[cfg(feature = "suite-0x0002")]
pub(super) use backend::MlDsa44;
#[cfg(feature = "suite-0x0003")]
pub(super) use backend::MlDsa65;
#[cfg(any(feature = "suite-0x0003", feature = "suite-0x0004"))]
pub(super) use backend::MlDsa87;
#[cfg(all(test, cpb_published_vectors))]
pub(super) use backend::sign_with_encoded_key;
pub(super) use backend::{ParameterSet, verify_with_context};
#[cfg(any(test, feature = "key-in-library"))]
pub(super) use backend::{key_pair, sign_with_context};

/// Bytes of the seed xi (FIPS 204, Algorithm 1).
pub(super) const SEED_LENGTH: usize = 32;
/// Bytes of `rnd` (FIPS 204, Algorithm 2).
pub(super) const RANDOMNESS_LENGTH: usize = 32;
/// The context string of every signature of the bus: empty (format 4.4).
const EMPTY_CONTEXT: &[u8] = &[];

/// `ML-DSA.Sign` with an empty context (format 4.4).
#[cfg(any(test, feature = "key-in-library"))]
#[inline(never)]
pub(super) fn sign<P: ParameterSet>(
    seed: &[u8],
    message: &[&[u8]],
    randomness: &[u8],
    signature: &mut [u8],
) -> Result<(), CryptoError> {
    sign_with_context::<P>(seed, message, EMPTY_CONTEXT, randomness, signature)
}

/// `ML-DSA.Verify` with an empty context (format 4.4).
#[inline(never)]
pub(super) fn verify<P: ParameterSet>(public: &[u8], message: &[&[u8]], signature: &[u8]) -> Result<(), CryptoError> {
    verify_with_context::<P>(public, message, EMPTY_CONTEXT, signature)
}

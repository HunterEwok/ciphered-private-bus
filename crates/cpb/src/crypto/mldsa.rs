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

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsaParams, Seed, Signature, SigningKey, VerifyingKey,
};
use shake::Update;
use zeroize::Zeroizing;

use super::one_shot_random::OneShotRandom;
use super::{CryptoError, check_signed_parts, write_exact};

/// Bytes of the seed xi (FIPS 204, Algorithm 1).
pub(super) const SEED_LENGTH: usize = 32;
/// Bytes of `rnd` (FIPS 204, Algorithm 2).
pub(super) const RANDOMNESS_LENGTH: usize = 32;
/// The context string of every signature of the bus: empty (format 4.4).
const EMPTY_CONTEXT: &[u8] = &[];

/// The signing key of a 32-byte seed; the copy of the seed is erased when it is dropped.
fn signing_key<P: MlDsaParams>(seed: &[u8]) -> Result<SigningKey<P>, CryptoError> {
    let seed = Zeroizing::new(Seed::try_from(seed).map_err(|_| CryptoError::Length)?);
    Ok(SigningKey::from_seed(&seed))
}

/// The key pair of `seed` (FIPS 204, Algorithm 6): the seed is the private key.
pub(super) fn key_pair<P: MlDsaParams>(seed: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
    let key = signing_key::<P>(seed)?;
    write_exact(public, &key.expanded_key().verifying_key().encode())?;
    write_exact(private, seed)
}

/// A hedged signature of `message` under the context `context` (FIPS 204, Algorithm 2) with an
/// expanded signing key.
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
    let mu = key
        .verifying_key()
        .compute_mu(
            |hash| {
                for part in message {
                    hash.update(part);
                }
                Ok(())
            },
            context,
        )
        .map_err(|_| CryptoError::Length)?;
    let value = key.sign_mu_randomized(&mu, &mut OneShotRandom::new(randomness)).map_err(|_| CryptoError::Sign)?;
    write_exact(signature, &value.encode())
}

/// A hedged signature of `message` under the context `context` with the key of a seed; the suites
/// give an empty context, the vectors of FIPS 204 others.
pub(super) fn sign_with_context<P: MlDsaParams>(
    seed: &[u8],
    message: &[&[u8]],
    context: &[u8],
    randomness: &[u8],
    signature: &mut [u8],
) -> Result<(), CryptoError> {
    let key = signing_key::<P>(seed).map_err(|_| CryptoError::Encoding)?;
    sign_with_key(key.expanded_key(), message, context, randomness, signature)
}

/// `ML-DSA.Sign` with an empty context (format 4.4).
pub(super) fn sign<P: MlDsaParams>(
    seed: &[u8],
    message: &[&[u8]],
    randomness: &[u8],
    signature: &mut [u8],
) -> Result<(), CryptoError> {
    sign_with_context::<P>(seed, message, EMPTY_CONTEXT, randomness, signature)
}

/// `ML-DSA.Verify` of `message` under the context `context` (FIPS 204, Algorithm 3).
pub(super) fn verify_with_context<P: MlDsaParams>(
    public: &[u8],
    message: &[&[u8]],
    context: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    check_signed_parts(message)?;
    let encoded_key = EncodedVerifyingKey::<P>::try_from(public).map_err(|_| CryptoError::Encoding)?;
    let encoded_signature = EncodedSignature::<P>::try_from(signature).map_err(|_| CryptoError::Encoding)?;
    let key = VerifyingKey::<P>::decode(&encoded_key);
    // A signature whose hint or response is malformed is one that does not verify (FIPS 204,
    // Algorithm 8, step 1 to 4).
    let value = Signature::<P>::decode(&encoded_signature).ok_or(CryptoError::Verify)?;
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

/// `ML-DSA.Verify` with an empty context (format 4.4).
pub(super) fn verify<P: MlDsaParams>(public: &[u8], message: &[&[u8]], signature: &[u8]) -> Result<(), CryptoError> {
    verify_with_context::<P>(public, message, EMPTY_CONTEXT, signature)
}

#[cfg(test)]
mod tests {
    use ml_dsa::MlDsa44;
    use rand_core::TryRng as _;

    use super::*;

    /// The seed of the key of the tests, and the byte of its `rnd`.
    const SEED_BYTE: u8 = 7;
    const RANDOMNESS_BYTE: u8 = 9;

    /// When the crate asks for the randomness of a signature a second time, or in another length,
    /// the source refuses, and the signature fails with an error: no signature over zeros, no
    /// panic.
    #[test]
    fn randomness_asked_twice_or_in_another_length_fails_the_signature() {
        let key = signing_key::<MlDsa44>(&[SEED_BYTE; SEED_LENGTH]).unwrap();
        let expanded = key.expanded_key();
        let mu = expanded
            .verifying_key()
            .compute_mu(
                |hash| {
                    hash.update(b"signature content");
                    Ok(())
                },
                EMPTY_CONTEXT,
            )
            .unwrap();
        let drawn = [RANDOMNESS_BYTE; RANDOMNESS_LENGTH];
        let mut source = OneShotRandom::new(&drawn);
        let mut taken = [0; RANDOMNESS_LENGTH];
        source.try_fill_bytes(&mut taken).unwrap();
        assert!(expanded.sign_mu_randomized(&mu, &mut source).is_err());
        let shorter = [RANDOMNESS_BYTE; RANDOMNESS_LENGTH - 1];
        assert!(expanded.sign_mu_randomized(&mu, &mut OneShotRandom::new(&shorter)).is_err());
        let longer = [RANDOMNESS_BYTE; RANDOMNESS_LENGTH + 1];
        assert!(expanded.sign_mu_randomized(&mu, &mut OneShotRandom::new(&longer)).is_err());
        // The bytes it was given, once and in their length, sign.
        assert!(expanded.sign_mu_randomized(&mu, &mut OneShotRandom::new(&drawn)).is_ok());
    }
}

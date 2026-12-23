// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The crate `ml-dsa`, in the parts that the library calls it in (`crates/cpb/src/crypto/mldsa.rs`).

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed, Signature,
    SigningKey, VerifyingKey,
};
use rand_core::{TryCryptoRng, TryRng};

use crate::{CONTEXT, PUBLIC_44, PUBLIC_65, PUBLIC_87, SEED, SIGNATURE_44, SIGNATURE_65, SIGNATURE_87};

/// Bytes of the message representative mu (FIPS 204, Algorithm 7).
const REPRESENTATIVE: usize = 64;

/// Gives its bytes to a request of exactly their length, and refuses every other request.
struct Given<'a>(&'a [u8; SEED]);

#[derive(Debug)]
struct OtherLength;

impl core::fmt::Display for OtherLength {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("another length")
    }
}

impl core::error::Error for OtherLength {}

impl TryRng for Given<'_> {
    type Error = OtherLength;

    fn try_next_u32(&mut self) -> Result<u32, OtherLength> {
        Err(OtherLength)
    }

    fn try_next_u64(&mut self) -> Result<u64, OtherLength> {
        Err(OtherLength)
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), OtherLength> {
        if destination.len() != self.0.len() {
            return Err(OtherLength);
        }
        destination.copy_from_slice(self.0);
        Ok(())
    }
}

impl TryCryptoRng for Given<'_> {}

#[inline(never)]
fn verifying_key<P: MlDsaParams>(encoded: &EncodedVerifyingKey<P>) -> VerifyingKey<P> {
    VerifyingKey::decode(encoded)
}

#[inline(never)]
fn verify_with_key<P: MlDsaParams>(key: &VerifyingKey<P>, message: &[u8], encoded: &EncodedSignature<P>) -> bool {
    let Some(signature) = Signature::<P>::decode(encoded) else {
        return false;
    };
    let representative = key.compute_mu(
        |hash| {
            shake::Update::update(hash, message);
            Ok(())
        },
        CONTEXT,
    );
    representative.is_ok_and(|mu| key.verify_mu(&mu, &signature))
}

#[inline(never)]
fn verify<P: MlDsaParams>(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(public), Ok(signature)) =
        (<&EncodedVerifyingKey<P>>::try_from(public), <&EncodedSignature<P>>::try_from(signature))
    else {
        return false;
    };
    let key = verifying_key::<P>(public);
    verify_with_key(&key, message, signature)
}

#[inline(never)]
fn signing_key<P: MlDsaParams>(seed: &Seed) -> SigningKey<P> {
    SigningKey::from_seed(seed)
}

#[inline(never)]
fn representative<P: MlDsaParams>(key: &ExpandedSigningKey<P>, message: &[u8]) -> Option<[u8; REPRESENTATIVE]> {
    let made = key.verifying_key().compute_mu(
        |hash| {
            shake::Update::update(hash, message);
            Ok(())
        },
        CONTEXT,
    );
    made.map(Into::into).ok()
}

#[inline(never)]
fn sign_representative<P: MlDsaParams>(
    key: &ExpandedSigningKey<P>,
    mu: &[u8; REPRESENTATIVE],
    randomness: &[u8; SEED],
    out: &mut [u8],
) -> bool {
    let Ok(signature) = key.sign_mu_randomized(mu.into(), &mut Given(randomness)) else {
        return false;
    };
    let encoded = signature.encode();
    if encoded.len() != out.len() {
        return false;
    }
    out.copy_from_slice(&encoded);
    true
}

#[inline(never)]
fn sign<P: MlDsaParams>(seed: &[u8; SEED], message: &[u8], randomness: &[u8; SEED], out: &mut [u8]) -> bool {
    let key = signing_key::<P>(seed.into());
    let Some(mu) = representative(key.expanded_key(), message) else {
        return false;
    };
    sign_representative(key.expanded_key(), &mu, randomness, out)
}

pub(crate) fn verify_44(public: &[u8; PUBLIC_44], message: &[u8], signature: &[u8; SIGNATURE_44]) -> bool {
    verify::<MlDsa44>(public, message, signature)
}

pub(crate) fn verify_65(public: &[u8; PUBLIC_65], message: &[u8], signature: &[u8; SIGNATURE_65]) -> bool {
    verify::<MlDsa65>(public, message, signature)
}

pub(crate) fn verify_87(public: &[u8; PUBLIC_87], message: &[u8], signature: &[u8; SIGNATURE_87]) -> bool {
    verify::<MlDsa87>(public, message, signature)
}

pub(crate) fn sign_44(
    seed: &[u8; SEED],
    message: &[u8],
    randomness: &[u8; SEED],
    out: &mut [u8; SIGNATURE_44],
) -> bool {
    sign::<MlDsa44>(seed, message, randomness, out)
}

pub(crate) fn sign_65(
    seed: &[u8; SEED],
    message: &[u8],
    randomness: &[u8; SEED],
    out: &mut [u8; SIGNATURE_65],
) -> bool {
    sign::<MlDsa65>(seed, message, randomness, out)
}

pub(crate) fn sign_87(
    seed: &[u8; SEED],
    message: &[u8],
    randomness: &[u8; SEED],
    out: &mut [u8; SIGNATURE_87],
) -> bool {
    sign::<MlDsa87>(seed, message, randomness, out)
}

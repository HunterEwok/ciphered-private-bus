// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! A signature whose random value the suite refuses is made with the next random bytes, and given
//! up after the most draws.

use super::{CryptoError, MAX_SIGNATURE_DRAWS, Signer, SuiteCrypto, sign_with_new_draws, suite_crypto};
use crate::codec::{CipherSuite, REGISTERED_SUITES};

/// The first byte tried for the candidate of a key pair, and the last.
const FIRST_CANDIDATE: u8 = 0x20;
const LAST_CANDIDATE: u8 = 0x3F;
/// The byte of random bytes a suite signs with.
const RANDOM_BYTE: u8 = 0x5A;
/// The byte of a signature buffer before a call.
const BEFORE: u8 = 0xEE;
/// What the tests sign.
const MESSAGE: &[&[u8]] = &[b"signature content"];

/// Each provider of the build.
fn providers() -> impl Iterator<Item = &'static dyn SuiteCrypto> {
    REGISTERED_SUITES.into_iter().filter_map(suite_crypto)
}

/// Whether the signature of `suite` draws `k` from the random bytes alone, so that bytes of zero
/// give a `k` of zero.
fn draws_k(suite: CipherSuite) -> bool {
    matches!(suite, CipherSuite::Gost256Gost512KuznyechikMgmStreebog256 | CipherSuite::Sm2Sm4GcmSm3)
}

/// The bytes of a signature of `signer`.
fn signature_length(crypto: &dyn SuiteCrypto, signer: Signer) -> usize {
    let lengths = crypto.suite().lengths();
    match signer {
        Signer::Device => lengths.device_signature,
        Signer::Owner => lengths.owner_signature,
    }
}

/// A key pair of `signer`: private key and public key.
fn key_pair(crypto: &dyn SuiteCrypto, signer: Signer) -> (Vec<u8>, Vec<u8>) {
    let sizes = crypto.private_lengths().signature(signer);
    let lengths = crypto.suite().lengths();
    let public_length = match signer {
        Signer::Device => lengths.device_key,
        Signer::Owner => lengths.owner_key,
    };
    let (mut private, mut public) = (vec![0; sizes.private_key], vec![0; public_length]);
    let made = (FIRST_CANDIDATE..=LAST_CANDIDATE)
        .any(|byte| crypto.signature_key_pair(signer, &vec![byte; sizes.candidate], &mut private, &mut public).is_ok());
    assert!(made, "{:?} {signer:?}", crypto.suite());
    (private, public)
}

#[test]
fn a_signature_whose_random_value_is_refused_is_made_with_the_next_random_bytes() {
    for crypto in providers() {
        let suite = crypto.suite();
        for signer in [Signer::Device, Signer::Owner] {
            let (private, public) = key_pair(crypto, signer);
            let mut randomness = vec![RANDOM_BYTE; crypto.private_lengths().signature(signer).randomness];
            let mut signature = vec![BEFORE; signature_length(crypto, signer)];
            let mut draws = 0_u32;
            // The first bytes drawn are zeros, the later ones are not.
            let signed = sign_with_new_draws(
                &mut randomness,
                &mut |bytes| {
                    bytes.fill(if draws == 0 { 0 } else { RANDOM_BYTE });
                    draws += 1;
                    Ok::<(), ()>(())
                },
                &mut |bytes| crypto.sign(signer, &private, MESSAGE, bytes, &mut signature),
            );
            assert_eq!(signed, Ok(Ok(())), "{suite:?} {signer:?}");
            assert_eq!(draws, if draws_k(suite) { 2 } else { 1 }, "{suite:?} {signer:?}");
            assert_eq!(crypto.verify(signer, &public, MESSAGE, &signature), Ok(()), "{suite:?} {signer:?}");
        }
    }
}

#[test]
fn a_signature_is_given_up_after_the_most_draws_and_nothing_is_written() {
    for crypto in providers().filter(|crypto| draws_k(crypto.suite())) {
        let suite = crypto.suite();
        for signer in [Signer::Device, Signer::Owner] {
            let (private, _) = key_pair(crypto, signer);
            let mut randomness = vec![RANDOM_BYTE; crypto.private_lengths().signature(signer).randomness];
            let mut signature = vec![BEFORE; signature_length(crypto, signer)];
            let mut draws = 0_u32;
            let signed = sign_with_new_draws(
                &mut randomness,
                &mut |bytes| {
                    bytes.fill(0);
                    draws += 1;
                    Ok::<(), ()>(())
                },
                &mut |bytes| crypto.sign(signer, &private, MESSAGE, bytes, &mut signature),
            );
            assert_eq!(signed, Ok(Err(CryptoError::Sign)), "{suite:?} {signer:?}");
            assert_eq!(draws, MAX_SIGNATURE_DRAWS, "{suite:?} {signer:?}");
            assert!(signature.iter().all(|byte| *byte == BEFORE), "{suite:?} {signer:?}");
        }
    }
}

#[test]
fn a_draw_that_fails_ends_the_signature_and_another_failure_of_the_signature_is_not_tried_again() {
    let mut randomness = [RANDOM_BYTE];
    let mut signatures = 0_u32;
    let signed = sign_with_new_draws(&mut randomness, &mut |_| Err(CryptoError::Length), &mut |_| {
        signatures += 1;
        Ok(())
    });
    assert_eq!((signed, signatures), (Err(CryptoError::Length), 0));

    let mut draws = 0_u32;
    let signed = sign_with_new_draws(
        &mut randomness,
        &mut |_| {
            draws += 1;
            Ok::<(), ()>(())
        },
        &mut |_| Err(CryptoError::Encoding),
    );
    assert_eq!((signed, draws), (Ok(Err(CryptoError::Encoding)), 1));
}

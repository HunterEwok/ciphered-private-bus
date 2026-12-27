// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Each provider of the build gives the errors its interface names, and the same error for the
//! same fault in every suite: a private key of the wrong length is refused for its length, a
//! private key of the right length that is not one for its encoding when signing and as the
//! decapsulation when decapsulating.

use super::{CryptoError, Signer, SuiteCrypto, suite_crypto};
use crate::codec::{CipherSuite, REGISTERED_SUITES};

/// The byte of the randomness and of the input keying material of the tests: any serves.
const FILLER: u8 = 7;

/// Each provider of the build.
fn providers() -> impl Iterator<Item = &'static dyn SuiteCrypto> {
    REGISTERED_SUITES.into_iter().filter_map(suite_crypto)
}

/// Whether the private keys of `suite` are seeds, so that bytes of zero are a key: those of ML-DSA,
/// SLH-DSA, ML-KEM and X-Wing. Zero is no scalar of a curve.
fn keeps_seeds(suite: CipherSuite) -> bool {
    matches!(
        suite,
        CipherSuite::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256
            | CipherSuite::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256
            | CipherSuite::MlDsa87MlKem1024Aes256GcmSha384
    )
}

#[test]
fn a_signing_key_of_the_wrong_length_is_refused_for_its_length_and_one_that_is_no_key_for_its_encoding() {
    let message: &[&[u8]] = &[b"signature content"];
    for crypto in providers() {
        let suite = crypto.suite();
        for signer in [Signer::Device, Signer::Owner] {
            let sizes = crypto.private_lengths().signature(signer);
            let lengths = suite.lengths();
            let signature_length = match signer {
                Signer::Device => lengths.device_signature,
                Signer::Owner => lengths.owner_signature,
            };
            let randomness = vec![FILLER; sizes.randomness];
            let mut signature = vec![0; signature_length];
            let zero = vec![0; sizes.private_key];
            let long = [zero.as_slice(), &[0]].concat();
            for wrong in [&[][..], &zero[1..], &long] {
                let signed = crypto.sign(signer, wrong, message, &randomness, &mut signature);
                assert_eq!(signed, Err(CryptoError::Length), "{suite:?} {signer:?} {}", wrong.len());
            }
            // Zero is no scalar of a curve; a seed is a key whatever its bytes.
            let signed = crypto.sign(signer, &zero, message, &randomness, &mut signature);
            let expected = if keeps_seeds(suite) { Ok(()) } else { Err(CryptoError::Encoding) };
            assert_eq!(signed, expected, "{suite:?} {signer:?}");
        }
    }
}

#[test]
fn a_decapsulation_key_that_is_no_key_is_refused_as_the_decapsulation() {
    for crypto in providers() {
        let suite = crypto.suite();
        let lengths = suite.lengths();
        let private_lengths = crypto.private_lengths();
        let mut private = vec![0; private_lengths.kem_private_key];
        let mut public = vec![0; lengths.session_key];
        crypto.kem_derive_key_pair(&vec![FILLER; private_lengths.kem_seed], &mut private, &mut public).unwrap();
        let mut shared = vec![0; lengths.shared_secret];
        let mut enc = vec![0; lengths.encapsulation];
        let randomness = vec![FILLER; private_lengths.kem_encapsulation_randomness];
        crypto.kem_encap(&public, &randomness, &mut shared, &mut enc).unwrap();
        // Zero is no scalar of a curve; a seed of ML-KEM or X-Wing is a key whatever its bytes,
        // and decapsulates by implicit rejection.
        let zero = vec![0; private_lengths.kem_private_key];
        let opened = crypto.kem_decap(&enc, &zero, &public, &mut shared);
        let expected = if keeps_seeds(suite) { Ok(()) } else { Err(CryptoError::Decap) };
        assert_eq!(opened, expected, "{suite:?}");
        let short = &zero[1..];
        assert_eq!(crypto.kem_decap(&enc, short, &public, &mut shared), Err(CryptoError::Length), "{suite:?}");
    }
}

#[test]
fn input_keying_material_shorter_than_the_seed_of_the_suite_is_refused_for_its_length() {
    for crypto in providers() {
        let suite = crypto.suite();
        let private_lengths = crypto.private_lengths();
        let mut private = vec![0; private_lengths.kem_private_key];
        let mut public = vec![0; suite.lengths().session_key];
        let seed = vec![FILLER; private_lengths.kem_seed];
        for short in [&[][..], &seed[1..]] {
            let derived = crypto.kem_derive_key_pair(short, &mut private, &mut public);
            assert_eq!(derived, Err(CryptoError::Length), "{suite:?} {}", short.len());
        }
        assert_eq!(crypto.kem_derive_key_pair(&seed, &mut private, &mut public), Ok(()), "{suite:?}");
    }
}

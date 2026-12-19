// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The provider of suite 0x0002 against the vectors of its primary sources
//! (`crates/cpb/testdata/sources/`, `crates/cpb/testdata/vectors-3109c2f/sources/xwing.json`):
//! ACVP of NIST for ML-DSA-44 and SLH-DSA-SHA2-192s, Project Wycheproof for ML-DSA-44 and for the
//! check of the ML-KEM-768 encapsulation key inside X-Wing, and Appendix C of the X-Wing draft.

#![cfg(feature = "suite-0x0002")]

use ml_dsa::{ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa44};
use serde_json::Value;

use super::unit_support::{hex_value as hex, source, wycheproof_where_applicable};
use super::{CryptoError, Signer, SuiteCrypto, mldsa, slhdsa, suite_crypto, xwing};
use crate::codec::CipherSuite;

const SUITE: CipherSuite = CipherSuite::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256;

/// Bytes of a public key and of a signature of ML-DSA-44 (FIPS 204, Section 4, Table 2).
const MLDSA_PUBLIC_KEY: usize = 1312;
const MLDSA_SIGNATURE: usize = 2420;
/// Bytes of a public key, of a private key and of a signature of SLH-DSA-SHA2-192s (FIPS 205,
/// Section 11, Table 2).
const SLHDSA_PUBLIC_KEY: usize = 48;
const SLHDSA_PRIVATE_KEY: usize = 96;
const SLHDSA_SIGNATURE: usize = 16_224;
/// n of SLH-DSA-SHA2-192s: `PK.seed` is the first n bytes of the public key.
const SLHDSA_SECURITY: usize = 24;
/// Bytes of an X-Wing private key, public key, ciphertext and shared secret.
const XWING_PRIVATE_KEY: usize = 32;
const XWING_PUBLIC_KEY: usize = 1216;
const XWING_CIPHERTEXT: usize = 1120;
const SHARED_SECRET: usize = 32;
/// Bytes of an ML-KEM-768 ciphertext at the start of an X-Wing ciphertext.
const MLKEM_CIPHERTEXT: usize = 1088;
/// Bytes of the X25519 part of an X-Wing public key and of the randomness of `Encap`.
const X25519_PART: usize = 32;
/// The cases of Appendix C of the X-Wing draft.
const XWING_CASES: usize = 3;
/// The deterministic `rnd` of ML-DSA (FIPS 204, Algorithm 2, step 6 to 7).
const DETERMINISTIC_RND: [u8; mldsa::RANDOMNESS_LENGTH] = [0; mldsa::RANDOMNESS_LENGTH];

fn crypto() -> &'static dyn SuiteCrypto {
    suite_crypto(SUITE).unwrap()
}

/// Every test of the groups of an ACVP file, with its group.
fn acvp_tests(text: &str) -> Vec<(Value, Value)> {
    let groups = source(text);
    let mut tests = Vec::new();
    for group in groups.as_array().unwrap() {
        for test in group["tests"].as_array().unwrap() {
            tests.push((group.clone(), test.clone()));
        }
    }
    assert!(!tests.is_empty());
    tests
}

#[test]
fn mldsa_44_key_generation_of_acvp() {
    for (_, test) in acvp_tests(include_str!("../../testdata/sources/acvp-ml-dsa-44-keygen.json")) {
        let (mut private, mut public) = ([0; mldsa::SEED_LENGTH], [0; MLDSA_PUBLIC_KEY]);
        crypto().signature_key_pair(Signer::Device, &hex(&test["seed"]), &mut private, &mut public).unwrap();
        assert_eq!(public.to_vec(), hex(&test["pk"]), "test {}", test["tcId"]);
        assert_eq!(private.to_vec(), hex(&test["seed"]));
    }
}

#[test]
fn mldsa_44_signatures_of_acvp() {
    for (group, test) in acvp_tests(include_str!("../../testdata/sources/acvp-ml-dsa-44-siggen-pure.json")) {
        let encoded = ExpandedSigningKeyBytes::<MlDsa44>::try_from(hex(&test["sk"]).as_slice()).unwrap();
        #[expect(deprecated, reason = "the vectors of ACVP give the expanded key, not its seed")]
        let key = ExpandedSigningKey::<MlDsa44>::from_expanded(&encoded);
        let randomness =
            if group["deterministic"].as_bool().unwrap() { DETERMINISTIC_RND.to_vec() } else { hex(&test["rnd"]) };
        let mut signature = vec![0; MLDSA_SIGNATURE];
        mldsa::sign_with_key(&key, &[&hex(&test["message"])], &hex(&test["context"]), &randomness, &mut signature)
            .unwrap();
        assert_eq!(signature, hex(&test["signature"]), "test {}", test["tcId"]);
    }
}

#[test]
fn mldsa_44_verification_of_acvp() {
    for (_, test) in acvp_tests(include_str!("../../testdata/sources/acvp-ml-dsa-44-sigver-pure.json")) {
        let verified = mldsa::verify_with_context::<MlDsa44>(
            &hex(&test["pk"]),
            &[&hex(&test["message"])],
            &hex(&test["context"]),
            &hex(&test["signature"]),
        );
        assert_eq!(
            verified.is_ok(),
            test["testPassed"].as_bool().unwrap(),
            "test {}: {}",
            test["tcId"],
            test["reason"]
        );
    }
}

#[test]
fn mldsa_44_signatures_of_wycheproof() {
    let count = wycheproof_where_applicable(
        "ML-DSA-44 sign",
        include_str!("../../testdata/sources/mldsa_44_sign_seed_test.json"),
        |group, test| {
            // A test that gives only mu is for an interface this crate does not have.
            let message = test.get("msg").map(hex)?;
            let seed = hex(&group["privateSeed"]);
            let context = test.get("ctx").map(hex).unwrap_or_default();
            let randomness = test.get("rnd").map_or_else(|| DETERMINISTIC_RND.to_vec(), hex);
            let mut signature = vec![0; MLDSA_SIGNATURE];
            let signed = mldsa::sign_with_context::<MlDsa44>(&seed, &[&message], &context, &randomness, &mut signature);
            if signed.is_err() {
                return Some(false);
            }
            let (mut private, mut public) = ([0; mldsa::SEED_LENGTH], [0; MLDSA_PUBLIC_KEY]);
            mldsa::key_pair::<MlDsa44>(&seed, &mut private, &mut public).unwrap();
            Some(signature == hex(&test["sig"]) && public.to_vec() == hex(&group["publicKey"]))
        },
    );
    assert!(count > 0);
}

#[test]
fn mldsa_44_verification_of_wycheproof() {
    let count = wycheproof_where_applicable(
        "ML-DSA-44 verify",
        include_str!("../../testdata/sources/mldsa_44_verify_test.json"),
        |group, test| {
            let context = test.get("ctx").map(hex).unwrap_or_default();
            Some(
                mldsa::verify_with_context::<MlDsa44>(
                    &hex(&group["publicKey"]),
                    &[&hex(&test["msg"])],
                    &context,
                    &hex(&test["sig"]),
                )
                .is_ok(),
            )
        },
    );
    assert!(count > 0);
}

#[test]
fn slhdsa_sha2_192s_key_generation_of_acvp() {
    for (_, test) in acvp_tests(include_str!("../../testdata/sources/acvp-slh-dsa-sha2-192s-keygen.json")) {
        let candidate = [hex(&test["skSeed"]), hex(&test["skPrf"]), hex(&test["pkSeed"])].concat();
        let (mut private, mut public) = ([0; SLHDSA_PRIVATE_KEY], [0; SLHDSA_PUBLIC_KEY]);
        crypto().signature_key_pair(Signer::Owner, &candidate, &mut private, &mut public).unwrap();
        assert_eq!((private.to_vec(), public.to_vec()), (hex(&test["sk"]), hex(&test["pk"])), "test {}", test["tcId"]);
    }
}

#[test]
fn slhdsa_sha2_192s_signatures_of_acvp() {
    for (group, test) in acvp_tests(include_str!("../../testdata/sources/acvp-slh-dsa-sha2-192s-siggen-pure.json")) {
        // The deterministic variant takes PK.seed as its randomness (FIPS 205, Algorithm 22).
        let randomness = if group["deterministic"].as_bool().unwrap() {
            hex(&test["pk"])[..SLHDSA_SECURITY].to_vec()
        } else {
            hex(&test["additionalRandomness"])
        };
        let mut signature = vec![0; SLHDSA_SIGNATURE];
        slhdsa::sign_with_context(
            &hex(&test["sk"]),
            &[&hex(&test["message"])],
            &hex(&test["context"]),
            &randomness,
            &mut signature,
        )
        .unwrap();
        assert_eq!(signature, hex(&test["signature"]), "test {}", test["tcId"]);
    }
}

#[test]
fn slhdsa_sha2_192s_verification_of_acvp() {
    for (_, test) in acvp_tests(include_str!("../../testdata/sources/acvp-slh-dsa-sha2-192s-sigver-pure.json")) {
        let verified = slhdsa::verify_with_context(
            &hex(&test["pk"]),
            &[&hex(&test["message"])],
            &hex(&test["context"]),
            &hex(&test["signature"]),
        );
        assert_eq!(
            verified.is_ok(),
            test["testPassed"].as_bool().unwrap(),
            "test {}: {}",
            test["tcId"],
            test["reason"]
        );
    }
}

#[test]
fn xwing_of_the_draft() {
    let cases = source(include_str!("../../testdata/vectors-3109c2f/sources/xwing.json"));
    let cases = cases["cases"].as_array().unwrap();
    assert_eq!(cases.len(), XWING_CASES);
    let crypto = crypto();
    for case in cases {
        let (private, public) = (hex(&case["sk"]), hex(&case["pk"]));
        let mut derived = [0; XWING_PUBLIC_KEY];
        xwing::public_key(&private, &mut derived).unwrap();
        assert_eq!(derived.to_vec(), public);
        let (mut shared, mut enc) = ([0; SHARED_SECRET], [0; XWING_CIPHERTEXT]);
        crypto.kem_encap(&public, &hex(&case["eseed"]), &mut shared, &mut enc).unwrap();
        assert_eq!((shared.to_vec(), enc.to_vec()), (hex(&case["ss"]), hex(&case["ct"])));
        let mut decapsulated = [0; SHARED_SECRET];
        crypto.kem_decap(&enc, &private, &public, &mut decapsulated).unwrap();
        assert_eq!(decapsulated, shared);
    }
}

#[test]
fn the_mlkem_key_check_inside_xwing_of_wycheproof() {
    let count = wycheproof_where_applicable(
        "ML-KEM-768 encapsulation inside X-Wing",
        include_str!("../../testdata/sources/mlkem_768_encaps_test.json"),
        |_, test| {
            // The ML-KEM part of an X-Wing key with any X25519 part, and the randomness of the
            // test for the ML-KEM part: the ML-KEM ciphertext must be that of the test.
            let mut public = hex(&test["ek"]);
            public.extend([0; X25519_PART]);
            let mut randomness = hex(&test["m"]);
            randomness.extend([1; X25519_PART]);
            let (mut shared, mut enc) = ([0; SHARED_SECRET], [0; XWING_CIPHERTEXT]);
            match crypto().kem_encap(&public, &randomness, &mut shared, &mut enc) {
                Ok(()) => Some(enc[..MLKEM_CIPHERTEXT] == hex(&test["c"])[..]),
                Err(error) => {
                    assert!(matches!(error, CryptoError::Encoding | CryptoError::Length), "test {}", test["tcId"]);
                    Some(false)
                }
            }
        },
    );
    assert!(count > 0);
}

#[test]
fn derived_key_pairs_and_hedged_signatures_round_trip() {
    let crypto = crypto();
    let lengths = crypto.private_lengths();
    let (mut private, mut public) = ([0; XWING_PRIVATE_KEY], [0; XWING_PUBLIC_KEY]);
    crypto.kem_derive_key_pair(b"input keying material", &mut private, &mut public).unwrap();
    let (mut shared, mut enc) = ([0; SHARED_SECRET], [0; XWING_CIPHERTEXT]);
    crypto.kem_encap(&public, &vec![2; lengths.kem_encapsulation_randomness], &mut shared, &mut enc).unwrap();
    let mut decapsulated = [0; SHARED_SECRET];
    crypto.kem_decap(&enc, &private, &public, &mut decapsulated).unwrap();
    assert_eq!(decapsulated, shared);
    let message: &[&[u8]] = &[b"signature content", b" in two parts"];
    for (signer, public_length, signature_length) in
        [(Signer::Device, MLDSA_PUBLIC_KEY, MLDSA_SIGNATURE), (Signer::Owner, SLHDSA_PUBLIC_KEY, SLHDSA_SIGNATURE)]
    {
        let sizes = lengths.signature(signer);
        let (mut private, mut public) = (vec![0; sizes.private_key], vec![0; public_length]);
        crypto.signature_key_pair(signer, &vec![3; sizes.candidate], &mut private, &mut public).unwrap();
        let (mut first, mut second) = (vec![0; signature_length], vec![0; signature_length]);
        crypto.sign(signer, &private, message, &vec![4; sizes.randomness], &mut first).unwrap();
        crypto.sign(signer, &private, message, &vec![5; sizes.randomness], &mut second).unwrap();
        // Other randomness gives another signature; both verify, and over the whole message only.
        assert_ne!(first, second);
        for signature in [&first, &second] {
            assert_eq!(crypto.verify(signer, &public, message, signature), Ok(()));
            assert_eq!(crypto.verify(signer, &public, &[b"signature content"], signature), Err(CryptoError::Verify));
        }
        // Randomness of another length is refused, not padded.
        assert_eq!(
            crypto.sign(signer, &private, message, &vec![4; sizes.randomness.checked_add(1).unwrap()], &mut first),
            Err(CryptoError::Length)
        );
    }
}

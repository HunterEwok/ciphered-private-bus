// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The provider of suite 0x0002 against the vectors of its primary sources: Appendix C of the
//! X-Wing draft (`crates/cpb/testdata/vectors-c4ce412/sources/xwing.json`), and, built with the
//! cfg `cpb_published_vectors`, ACVP of NIST for ML-DSA-44 and SLH-DSA-SHA2-192s and Project
//! Wycheproof for ML-DSA-44 and for the check of the ML-KEM-768 encapsulation key inside X-Wing
//! (`crates/cpb/testdata/sources.txt`).

#![cfg(feature = "suite-0x0002")]

use super::unit_support::{hex_value as hex, source};
use super::{CryptoError, Signer, SuiteCrypto, suite_crypto, xwing};
use crate::codec::CipherSuite;

const SUITE: CipherSuite = CipherSuite::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256;

/// Bytes of a public key and of a signature of ML-DSA-44 (FIPS 204, Section 4, Table 2).
const MLDSA_PUBLIC_KEY: usize = 1312;
const MLDSA_SIGNATURE: usize = 2420;
/// Bytes of a public key and of a signature of SLH-DSA-SHA2-192s (FIPS 205, Section 11, Table 2).
const SLHDSA_PUBLIC_KEY: usize = 48;
const SLHDSA_SIGNATURE: usize = 16_224;
/// Bytes of an X-Wing private key, public key, ciphertext and shared secret.
const XWING_PRIVATE_KEY: usize = 32;
const XWING_PUBLIC_KEY: usize = 1216;
const XWING_CIPHERTEXT: usize = 1120;
const SHARED_SECRET: usize = 32;
/// The cases of Appendix C of the X-Wing draft.
const XWING_CASES: usize = 3;

/// Bytes that fill the seed of a signing key and the randomness of two signatures: any values
/// serve, and the two signatures differ only by their randomness.
const SEED_BYTE: u8 = 3;
const FIRST_RANDOMNESS_BYTE: u8 = 4;
const SECOND_RANDOMNESS_BYTE: u8 = 5;
/// The byte that fills the randomness of `Encap`.
const ENCAPSULATION_RANDOMNESS_BYTE: u8 = 2;

fn crypto() -> &'static dyn SuiteCrypto {
    suite_crypto(SUITE).unwrap()
}

#[test]
fn xwing_of_the_draft() {
    let cases = source(include_str!("../../testdata/vectors-c4ce412/sources/xwing.json"));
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
fn derived_key_pairs_and_hedged_signatures_round_trip() {
    let crypto = crypto();
    let lengths = crypto.private_lengths();
    let (mut private, mut public) = ([0; XWING_PRIVATE_KEY], [0; XWING_PUBLIC_KEY]);
    crypto.kem_derive_key_pair(&vec![SEED_BYTE; lengths.kem_seed], &mut private, &mut public).unwrap();
    let (mut shared, mut enc) = ([0; SHARED_SECRET], [0; XWING_CIPHERTEXT]);
    crypto
        .kem_encap(
            &public,
            &vec![ENCAPSULATION_RANDOMNESS_BYTE; lengths.kem_encapsulation_randomness],
            &mut shared,
            &mut enc,
        )
        .unwrap();
    let mut decapsulated = [0; SHARED_SECRET];
    crypto.kem_decap(&enc, &private, &public, &mut decapsulated).unwrap();
    assert_eq!(decapsulated, shared);
    let message: &[&[u8]] = &[b"signature content", b" in two parts"];
    for (signer, public_length, signature_length) in
        [(Signer::Device, MLDSA_PUBLIC_KEY, MLDSA_SIGNATURE), (Signer::Owner, SLHDSA_PUBLIC_KEY, SLHDSA_SIGNATURE)]
    {
        let sizes = lengths.signature(signer);
        let (mut private, mut public) = (vec![0; sizes.private_key], vec![0; public_length]);
        crypto.signature_key_pair(signer, &vec![SEED_BYTE; sizes.candidate], &mut private, &mut public).unwrap();
        let (mut first, mut second) = (vec![0; signature_length], vec![0; signature_length]);
        crypto.sign(signer, &private, message, &vec![FIRST_RANDOMNESS_BYTE; sizes.randomness], &mut first).unwrap();
        crypto.sign(signer, &private, message, &vec![SECOND_RANDOMNESS_BYTE; sizes.randomness], &mut second).unwrap();
        // Other randomness gives another signature; both verify, and over the whole message only.
        assert_ne!(first, second);
        // Hedged (FIPS 204, Algorithm 2; FIPS 205, Algorithm 22): the randomness is `rnd` or
        // `opt_rand`, the only random input, which the algorithm mixes with the key and the
        // message; the same randomness signs the same message the same way.
        let mut again = vec![0; signature_length];
        crypto.sign(signer, &private, message, &vec![FIRST_RANDOMNESS_BYTE; sizes.randomness], &mut again).unwrap();
        assert_eq!(again, first);
        for signature in [&first, &second] {
            assert_eq!(crypto.verify(signer, &public, message, signature), Ok(()));
            assert_eq!(crypto.verify(signer, &public, &[b"signature content"], signature), Err(CryptoError::Verify));
        }
        // Randomness of another length is refused, not padded.
        assert_eq!(
            crypto.sign(
                signer,
                &private,
                message,
                &vec![FIRST_RANDOMNESS_BYTE; sizes.randomness.checked_add(1).unwrap()],
                &mut first
            ),
            Err(CryptoError::Length)
        );
    }
}

/// The tests of the published files of ACVP and Wycheproof.
#[cfg(cpb_published_vectors)]
mod published {

    use super::super::mldsa::MlDsa44;
    use super::super::unit_mldsa::{self, MlDsaVectors, acvp_tests, pure_form};
    use super::super::unit_support::{published, wycheproof_where_applicable};
    use super::super::{mldsa, slhdsa};
    use super::*;

    /// n of SLH-DSA-SHA2-192s: `PK.seed` is the first n bytes of the public key.
    const SLHDSA_SECURITY: usize = 24;
    /// Bytes of an ML-KEM-768 ciphertext at the start of an X-Wing ciphertext.
    const MLKEM_CIPHERTEXT: usize = 1088;
    /// Bytes of the X25519 part of an X-Wing public key and of the randomness of `Encap`.
    const X25519_PART: usize = 32;
    /// Bytes of a private key of SLH-DSA-SHA2-192s (FIPS 205, Section 11, Table 2).
    const SLHDSA_PRIVATE_KEY: usize = 96;
    /// SLH-DSA-SHA2-192s by its name in ACVP, and the files of ACVP for SLH-DSA.
    const SLHDSA_NAME: &str = "SLH-DSA-SHA2-192s";
    const SLHDSA_KEY_GENERATION: &str = "SLH-DSA-keyGen-FIPS205.json";
    const SLHDSA_SIGNATURES: &str = "SLH-DSA-sigGen-FIPS205.json";
    const SLHDSA_VERIFICATION: &str = "SLH-DSA-sigVer-FIPS205.json";

    const MLDSA_44: MlDsaVectors = MlDsaVectors {
        name: "ML-DSA-44",
        public_key: MLDSA_PUBLIC_KEY,
        signature: MLDSA_SIGNATURE,
        wycheproof_signatures: "mldsa_44_sign_seed_test.json",
        wycheproof_verification: "mldsa_44_verify_test.json",
    };

    #[test]
    fn mldsa_44_key_generation_of_acvp() {
        unit_mldsa::key_generation_of_acvp::<MlDsa44>(&MLDSA_44);
        // The device key of the suite is ML-DSA-44, made from the same seed.
        let (_, test) = MLDSA_44.acvp_key_generation().swap_remove(0);
        let (mut private, mut public) = ([0; mldsa::SEED_LENGTH], [0; MLDSA_PUBLIC_KEY]);
        crypto().signature_key_pair(Signer::Device, &hex(&test["seed"]), &mut private, &mut public).unwrap();
        assert_eq!(public.to_vec(), hex(&test["pk"]));
    }

    #[test]
    fn mldsa_44_signatures_of_acvp() {
        unit_mldsa::signatures_of_acvp::<MlDsa44>(&MLDSA_44);
    }

    #[test]
    fn mldsa_44_verification_of_acvp() {
        unit_mldsa::verification_of_acvp::<MlDsa44>(&MLDSA_44);
    }

    #[test]
    fn mldsa_44_signatures_of_wycheproof() {
        unit_mldsa::signatures_of_wycheproof::<MlDsa44>(&MLDSA_44);
    }

    #[test]
    fn mldsa_44_verification_of_wycheproof() {
        unit_mldsa::verification_of_wycheproof::<MlDsa44>(&MLDSA_44);
    }

    #[test]
    fn slhdsa_sha2_192s_key_generation_of_acvp() {
        for (_, test) in acvp_tests(SLHDSA_KEY_GENERATION, |group| group["parameterSet"] == SLHDSA_NAME) {
            let candidate = [hex(&test["skSeed"]), hex(&test["skPrf"]), hex(&test["pkSeed"])].concat();
            let (mut private, mut public) = ([0; SLHDSA_PRIVATE_KEY], [0; SLHDSA_PUBLIC_KEY]);
            crypto().signature_key_pair(Signer::Owner, &candidate, &mut private, &mut public).unwrap();
            assert_eq!(
                (private.to_vec(), public.to_vec()),
                (hex(&test["sk"]), hex(&test["pk"])),
                "test {}",
                test["tcId"]
            );
        }
    }

    #[test]
    fn slhdsa_sha2_192s_signatures_of_acvp() {
        for (group, test) in
            acvp_tests(SLHDSA_SIGNATURES, |group| group["parameterSet"] == SLHDSA_NAME && pure_form(group))
        {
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
        for (_, test) in
            acvp_tests(SLHDSA_VERIFICATION, |group| group["parameterSet"] == SLHDSA_NAME && pure_form(group))
        {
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
    fn the_mlkem_key_check_inside_xwing_of_wycheproof() {
        let count = wycheproof_where_applicable(
            "ML-KEM-768 encapsulation inside X-Wing",
            &published("mlkem_768_encaps_test.json"),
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
}

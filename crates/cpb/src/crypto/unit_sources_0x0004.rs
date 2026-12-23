// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The provider of suite 0x0004 against the vectors of its primary sources: Appendix A.3 of the
//! HPKE-PQ draft for ML-KEM-1024 in HPKE with HKDF-SHA384 and AES-256-GCM
//! (`crates/cpb/testdata/vectors-2e9cffb/sources/hpke_pq.json`), and, built with the cfg
//! `cpb_published_vectors`, ACVP of NIST and Project Wycheproof for ML-DSA-87 and Project
//! Wycheproof for ML-KEM-1024, AES-256-GCM, HMAC-SHA384 and HKDF-SHA384
//! (`crates/cpb/testdata/sources.txt`). SHA-384 and HMAC-SHA384 also against RFC 6234 and
//! RFC 4231.

#![cfg(feature = "suite-0x0004")]

use super::hpke::HpkeContext;
use super::unit_support::{cases, hex_value as hex, in_two, source};
use super::{CryptoError, Signer, SuiteCrypto, mldsa, suite_crypto};
use crate::codec::CipherSuite;

const SUITE: CipherSuite = CipherSuite::MlDsa87MlKem1024Aes256GcmSha384;

/// Bytes of an ML-KEM-1024 seed, encapsulation key, ciphertext and shared secret (FIPS 203,
/// Section 8, Table 3; \[HPKE-PQ\], Section 3).
const MLKEM_SEED: usize = 64;
const MLKEM_PUBLIC_KEY: usize = 1568;
const SHARED_SECRET: usize = 32;
/// Bytes of a public key and of a signature of ML-DSA-87 (FIPS 204, Section 4, Table 2).
const MLDSA_87_PUBLIC_KEY: usize = 2592;
const MLDSA_87_SIGNATURE: usize = 4627;
/// `kem_id` of ML-KEM-1024 in the HPKE-PQ draft.
const MLKEM_1024_KEM_ID: u64 = 0x42;

/// Bytes that fill the seed of a signing key and the randomness of two signatures: any values
/// serve, and the two signatures differ only by their randomness.
const SEED_BYTE: u8 = 3;
const FIRST_RANDOMNESS_BYTE: u8 = 4;
const SECOND_RANDOMNESS_BYTE: u8 = 5;

fn crypto() -> &'static dyn SuiteCrypto {
    suite_crypto(SUITE).unwrap()
}

/// Bytes of an output of SHA-384.
const SHA384_OUTPUT: usize = 48;

#[test]
fn sha384_gives_the_digests_of_rfc_6234() {
    let crypto = crypto();
    let mut checked = 0_usize;
    for case in cases(include_str!("../../testdata/vectors-2e9cffb/sources/rfc6234.json")) {
        if case["hash"] != "SHA-384" {
            continue;
        }
        let repeat = usize::try_from(case["repeat"].as_u64().unwrap()).unwrap();
        let message = hex(&case["message"]).repeat(repeat);
        let mut digest = [0; SHA384_OUTPUT];
        crypto.hash(&in_two(&message), &mut digest).unwrap();
        assert_eq!(digest.to_vec(), hex(&case["digest"]), "test {}", case["test"]);
        checked = checked.checked_add(1).unwrap();
    }
    assert!(checked > 0);
}

#[test]
fn hmac_sha384_gives_the_codes_of_rfc_4231() {
    let crypto = crypto();
    let mut checked = 0_usize;
    for case in cases(include_str!("../../testdata/vectors-2e9cffb/sources/rfc4231.json")) {
        // Section 4.6 gives a code cut to its first bytes: the full code begins with them.
        let expected = hex(&case["hmac_sha384"]);
        let mut code = [0; SHA384_OUTPUT];
        crypto.hmac(&hex(&case["key"]), &in_two(&hex(&case["data"])), &mut code).unwrap();
        assert_eq!(code[..expected.len()], expected[..], "section {}", case["section"]);
        checked = checked.checked_add(1).unwrap();
    }
    assert!(checked > 0);
}

/// Both signatures of the suite are ML-DSA-87, by the lengths of their keys and signatures, and
/// hedged.
#[test]
fn both_signers_are_mldsa_87_and_hedged() {
    let crypto = crypto();
    let lengths = crypto.private_lengths();
    let message: &[&[u8]] = &[b"signature content"];
    for signer in [Signer::Device, Signer::Owner] {
        let sizes = lengths.signature(signer);
        assert_eq!((sizes.private_key, sizes.randomness), (mldsa::SEED_LENGTH, mldsa::RANDOMNESS_LENGTH));
        let (mut private, mut public) = (vec![0; sizes.private_key], vec![0; MLDSA_87_PUBLIC_KEY]);
        crypto.signature_key_pair(signer, &vec![SEED_BYTE; sizes.candidate], &mut private, &mut public).unwrap();
        let (mut first, mut second) = (vec![0; MLDSA_87_SIGNATURE], vec![0; MLDSA_87_SIGNATURE]);
        crypto.sign(signer, &private, message, &vec![FIRST_RANDOMNESS_BYTE; sizes.randomness], &mut first).unwrap();
        crypto.sign(signer, &private, message, &vec![SECOND_RANDOMNESS_BYTE; sizes.randomness], &mut second).unwrap();
        assert_ne!(first, second);
        // Hedged (FIPS 204, Algorithm 2): the randomness is `rnd`, the only random input, which
        // the algorithm mixes with the key and the message; the same randomness signs the same
        // message the same way.
        let mut again = vec![0; MLDSA_87_SIGNATURE];
        crypto.sign(signer, &private, message, &vec![FIRST_RANDOMNESS_BYTE; sizes.randomness], &mut again).unwrap();
        assert_eq!(again, first);
        assert_eq!(crypto.verify(signer, &public, message, &first), Ok(()));
        assert_eq!(crypto.verify(signer, &public, &[b"another"], &second), Err(CryptoError::Verify));
    }
}

/// ML-KEM-1024 with HKDF-SHA384 and AES-256-GCM in HPKE (\[HPKE-PQ\], Appendix A.3.1): `Decap`, the
/// key schedule, every encryption in order and every export.
#[test]
fn hpke_of_the_pq_draft() {
    let file = source(include_str!("../../testdata/vectors-2e9cffb/sources/hpke_pq.json"));
    let cases: Vec<_> = file["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["kem_id"].as_u64() == Some(MLKEM_1024_KEM_ID))
        .collect();
    assert!(!cases.is_empty());
    let crypto = crypto();
    for case in cases {
        let (private, public) = (hex(&case["skRm"]), hex(&case["pkRm"]));
        let mut derived = [0; MLKEM_PUBLIC_KEY];
        let mut seed = [0; MLKEM_SEED];
        crypto.kem_derive_key_pair(&private, &mut seed, &mut derived).unwrap();
        assert_eq!(derived.to_vec(), public);
        let enc = hex(&case["enc"]);
        let mut shared = [0; SHARED_SECRET];
        crypto.kem_decap(&enc, &private, &public, &mut shared).unwrap();
        assert_eq!(shared.to_vec(), hex(&case["shared_secret"]));
        let mut receiver =
            HpkeContext::setup_base_receiver(crypto, &enc, &private, &public, &hex(&case["info"])).unwrap();
        for encryption in case["encryptions"].as_array().unwrap() {
            let plaintext = hex(&encryption["pt"]);
            let mut buffer = hex(&encryption["ct"]);
            receiver.open(crypto, &hex(&encryption["aad"]), &mut buffer).unwrap();
            assert_eq!(buffer[..plaintext.len()], plaintext[..]);
        }
        for export in case["exports"].as_array().unwrap() {
            let length: usize = export["L"]
                .as_str()
                .map_or_else(|| usize::try_from(export["L"].as_u64().unwrap()).unwrap(), |text| text.parse().unwrap());
            let mut out = vec![0; length];
            receiver.export(crypto, &hex(&export["exporter_context"]), &mut out).unwrap();
            assert_eq!(out, hex(&export["exported_value"]));
        }
    }
}

/// The tests of the published files of ACVP and Wycheproof.
#[cfg(cpb_published_vectors)]
mod published {
    use ml_dsa::MlDsa87;

    use super::super::unit_mldsa::{self, MLDSA_87};
    use super::super::unit_support::{published, wycheproof_where_applicable};
    use super::*;

    /// Bytes of an ML-KEM-1024 ciphertext (FIPS 203, Section 8, Table 3).
    const MLKEM_CIPHERTEXT: usize = 1568;
    /// Bytes of SHA-384, and of an AES-GCM tag.
    const HASH: usize = 48;
    const TAG: usize = 16;
    /// Bits in a byte, for the sizes Wycheproof gives in bits.
    const BITS_PER_BYTE: usize = 8;
    /// The key, nonce and tag sizes of AES-256-GCM in bits (RFC 5116, Section 5.2): the groups of
    /// Wycheproof with other sizes are for other algorithms.
    const AES_256_KEY_BITS: u64 = 256;
    const GCM_NONCE_BITS: u64 = 96;
    const GCM_TAG_BITS: u64 = 128;

    fn size_in_bytes(bits: &serde_json::Value) -> usize {
        usize::try_from(bits.as_u64().unwrap()).unwrap().checked_div(BITS_PER_BYTE).unwrap()
    }

    #[test]
    fn mldsa_87_of_acvp() {
        unit_mldsa::acvp_of::<MlDsa87>(&MLDSA_87);
    }

    #[test]
    fn mldsa_87_of_wycheproof() {
        unit_mldsa::wycheproof_of::<MlDsa87>(&MLDSA_87);
    }

    /// Both signers make the keys that ACVP gives for a seed of ML-DSA-87.
    #[test]
    fn both_signers_make_the_keys_of_acvp() {
        let crypto = crypto();
        let (_, test) = MLDSA_87.acvp_key_generation().swap_remove(0);
        for signer in [Signer::Device, Signer::Owner] {
            let (mut private, mut public) = (vec![0; mldsa::SEED_LENGTH], vec![0; MLDSA_87.public_key]);
            crypto.signature_key_pair(signer, &hex(&test["seed"]), &mut private, &mut public).unwrap();
            assert_eq!(public, hex(&test["pk"]));
        }
    }

    /// Key generation from the seed `d || z` and decapsulation, including the implicit rejection of
    /// a ciphertext that does not match.
    #[test]
    fn mlkem_1024_of_wycheproof() {
        let count = wycheproof_where_applicable("ML-KEM-1024", &published("mlkem_1024_test.json"), |_, test| {
            let seed = hex(&test["seed"]);
            let (mut private, mut public) = ([0; MLKEM_SEED], [0; MLKEM_PUBLIC_KEY]);
            if crypto().kem_derive_key_pair(&seed, &mut private, &mut public).is_err() {
                return Some(false);
            }
            if public.to_vec() != hex(&test["ek"]) {
                return Some(false);
            }
            let mut shared = [0; SHARED_SECRET];
            Some(
                crypto().kem_decap(&hex(&test["c"]), &private, &public, &mut shared).is_ok()
                    && shared.to_vec() == hex(&test["K"]),
            )
        });
        assert!(count > 0);
    }

    /// Encapsulation with given randomness, and the check of the encapsulation key (FIPS 203,
    /// Section 7.2).
    #[test]
    fn mlkem_1024_encapsulation_of_wycheproof() {
        let count =
            wycheproof_where_applicable("ML-KEM-1024 Encaps", &published("mlkem_1024_encaps_test.json"), |_, test| {
                let (mut shared, mut enc) = ([0; SHARED_SECRET], [0; MLKEM_CIPHERTEXT]);
                match crypto().kem_encap(&hex(&test["ek"]), &hex(&test["m"]), &mut shared, &mut enc) {
                    Ok(()) => Some(enc.to_vec() == hex(&test["c"]) && shared.to_vec() == hex(&test["K"])),
                    Err(error) => {
                        assert!(matches!(error, CryptoError::Encoding | CryptoError::Length), "test {}", test["tcId"]);
                        Some(false)
                    }
                }
            });
        assert!(count > 0);
    }

    #[test]
    fn aes_256_gcm_of_wycheproof() {
        let count = wycheproof_where_applicable("AES-256-GCM", &published("aes_gcm_test.json"), |group, test| {
            let sizes = (group["keySize"].as_u64(), group["ivSize"].as_u64(), group["tagSize"].as_u64());
            if sizes != (Some(AES_256_KEY_BITS), Some(GCM_NONCE_BITS), Some(GCM_TAG_BITS)) {
                return None;
            }
            let (key, nonce, aad, message) =
                (hex(&test["key"]), hex(&test["iv"]), hex(&test["aad"]), hex(&test["msg"]));
            let mut sealed = hex(&test["ct"]);
            sealed.extend(hex(&test["tag"]));
            let mut opened = sealed.clone();
            let opens = crypto().aead_open(&key, &nonce, &aad, &mut opened).is_ok()
                && opened[..opened.len().checked_sub(TAG).unwrap()] == message[..];
            if opens {
                let mut buffer = message.clone();
                buffer.extend([0; TAG]);
                crypto().aead_seal(&key, &nonce, &aad, &mut buffer).unwrap();
                assert_eq!(buffer, sealed, "test {}", test["tcId"]);
            }
            Some(opens)
        });
        assert!(count > 0);
    }

    #[test]
    fn hkdf_sha384_of_wycheproof() {
        let count = wycheproof_where_applicable("HKDF-SHA384", &published("hkdf_sha384_test.json"), |_, test| {
            let mut prk = [0; HASH];
            crypto().hkdf_extract(&hex(&test["salt"]), &[&hex(&test["ikm"])], &mut prk).unwrap();
            let mut okm = vec![0; usize::try_from(test["size"].as_u64().unwrap()).unwrap()];
            Some(crypto().hkdf_expand(&prk, &[&hex(&test["info"])], &mut okm).is_ok() && okm == hex(&test["okm"]))
        });
        assert!(count > 0);
    }

    #[test]
    fn hmac_sha384_of_wycheproof() {
        let count = wycheproof_where_applicable("HMAC-SHA384", &published("hmac_sha384_test.json"), |group, test| {
            let tag_bytes = size_in_bytes(&group["tagSize"]);
            let mut tag = [0; HASH];
            crypto().hmac(&hex(&test["key"]), &[&hex(&test["msg"])], &mut tag).unwrap();
            let expected = hex(&test["tag"]);
            Some(expected.len() == tag_bytes && tag[..tag_bytes] == expected[..])
        });
        assert!(count > 0);
    }
}

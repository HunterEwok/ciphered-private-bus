// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The checks of [`super::mldsa`] against ACVP of NIST and Project Wycheproof, for any parameter
//! set: each suite with ML-DSA calls them with its parameter sets. They read the published files
//! of `crates/cpb/testdata/sources.txt` and are built with the cfg `cpb_published_vectors`.

#![cfg(all(any(feature = "suite-0x0002", feature = "suite-0x0003", feature = "suite-0x0004"), cpb_published_vectors))]

use ml_dsa::{ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsaParams};
use serde_json::Value;

use super::mldsa;
use super::unit_support::{hex_value as hex, published, source, wycheproof_where_applicable};

/// The deterministic `rnd` of ML-DSA (FIPS 204, Algorithm 2, step 6 to 7).
const DETERMINISTIC_RND: [u8; mldsa::RANDOMNESS_LENGTH] = [0; mldsa::RANDOMNESS_LENGTH];

/// The files of ACVP for ML-DSA: every parameter set and interface in each.
const ACVP_KEY_GENERATION: &str = "ML-DSA-keyGen-FIPS204.json";
const ACVP_SIGNATURES: &str = "ML-DSA-sigGen-FIPS204.json";
const ACVP_VERIFICATION: &str = "ML-DSA-sigVer-FIPS204.json";

/// One parameter set of ML-DSA, by its name in ACVP, the lengths of its keys and signatures
/// (FIPS 204, Section 4, Table 2), and its files of Wycheproof.
#[derive(Clone, Copy, Debug)]
pub(super) struct MlDsaVectors {
    pub(super) name: &'static str,
    pub(super) public_key: usize,
    pub(super) signature: usize,
    pub(super) wycheproof_signatures: &'static str,
    pub(super) wycheproof_verification: &'static str,
}

impl MlDsaVectors {
    /// The key generation tests of ACVP for this parameter set.
    pub(super) fn acvp_key_generation(&self) -> Vec<(Value, Value)> {
        acvp_tests(ACVP_KEY_GENERATION, |group| group["parameterSet"] == self.name)
    }
}

/// Bytes of a public key and of a signature of ML-DSA-87 (FIPS 204, Section 4, Table 2).
#[cfg(any(feature = "suite-0x0003", feature = "suite-0x0004"))]
const MLDSA_87_PUBLIC_KEY: usize = 2592;
#[cfg(any(feature = "suite-0x0003", feature = "suite-0x0004"))]
const MLDSA_87_SIGNATURE: usize = 4627;

/// ML-DSA-87: the owner signature of suite 0x0003 and both signatures of suite 0x0004.
#[cfg(any(feature = "suite-0x0003", feature = "suite-0x0004"))]
pub(super) const MLDSA_87: MlDsaVectors = MlDsaVectors {
    name: "ML-DSA-87",
    public_key: MLDSA_87_PUBLIC_KEY,
    signature: MLDSA_87_SIGNATURE,
    wycheproof_signatures: "mldsa_87_sign_seed_test.json",
    wycheproof_verification: "mldsa_87_verify_test.json",
};

/// The three checks of ACVP.
#[cfg(any(feature = "suite-0x0003", feature = "suite-0x0004"))]
pub(super) fn acvp_of<P: MlDsaParams>(vectors: &MlDsaVectors) {
    key_generation_of_acvp::<P>(vectors);
    signatures_of_acvp::<P>(vectors);
    verification_of_acvp::<P>(vectors);
}

/// The two checks of Wycheproof.
#[cfg(any(feature = "suite-0x0003", feature = "suite-0x0004"))]
pub(super) fn wycheproof_of<P: MlDsaParams>(vectors: &MlDsaVectors) {
    signatures_of_wycheproof::<P>(vectors);
    verification_of_wycheproof::<P>(vectors);
}

/// Every test of the groups of a published ACVP file that `keep` keeps, with its group.
pub(super) fn acvp_tests(file: &str, keep: impl Fn(&Value) -> bool) -> Vec<(Value, Value)> {
    let file = source(&published(file));
    let mut tests = Vec::new();
    for group in file["testGroups"].as_array().unwrap().iter().filter(|group| keep(group)) {
        for test in group["tests"].as_array().unwrap() {
            tests.push((group.clone(), test.clone()));
        }
    }
    assert!(!tests.is_empty());
    tests
}

/// Whether a signature group of ACVP is of the form the format uses: pure, through the external
/// interface, with the message and not mu (format 4.4).
pub(super) fn pure_form(group: &Value) -> bool {
    group["signatureInterface"] == "external"
        && group["preHash"] == "pure"
        && !group.get("externalMu").and_then(Value::as_bool).unwrap_or(false)
}

pub(super) fn key_generation_of_acvp<P: MlDsaParams>(vectors: &MlDsaVectors) {
    for (_, test) in vectors.acvp_key_generation() {
        let (mut private, mut public) = ([0; mldsa::SEED_LENGTH], vec![0; vectors.public_key]);
        mldsa::key_pair::<P>(&hex(&test["seed"]), &mut private, &mut public).unwrap();
        assert_eq!(public, hex(&test["pk"]), "{} test {}", vectors.name, test["tcId"]);
        assert_eq!(private.to_vec(), hex(&test["seed"]));
    }
}

pub(super) fn signatures_of_acvp<P: MlDsaParams>(vectors: &MlDsaVectors) {
    for (group, test) in acvp_tests(ACVP_SIGNATURES, |group| group["parameterSet"] == vectors.name && pure_form(group))
    {
        let encoded = ExpandedSigningKeyBytes::<P>::try_from(hex(&test["sk"]).as_slice()).unwrap();
        #[expect(deprecated, reason = "the vectors of ACVP give the expanded key, not its seed")]
        let key = ExpandedSigningKey::<P>::from_expanded(&encoded);
        let randomness =
            if group["deterministic"].as_bool().unwrap() { DETERMINISTIC_RND.to_vec() } else { hex(&test["rnd"]) };
        let mut signature = vec![0; vectors.signature];
        mldsa::sign_with_key(&key, &[&hex(&test["message"])], &hex(&test["context"]), &randomness, &mut signature)
            .unwrap();
        assert_eq!(signature, hex(&test["signature"]), "{} test {}", vectors.name, test["tcId"]);
    }
}

pub(super) fn verification_of_acvp<P: MlDsaParams>(vectors: &MlDsaVectors) {
    for (_, test) in acvp_tests(ACVP_VERIFICATION, |group| group["parameterSet"] == vectors.name && pure_form(group)) {
        let verified = mldsa::verify_with_context::<P>(
            &hex(&test["pk"]),
            &[&hex(&test["message"])],
            &hex(&test["context"]),
            &hex(&test["signature"]),
        );
        assert_eq!(
            verified.is_ok(),
            test["testPassed"].as_bool().unwrap(),
            "{} test {}: {}",
            vectors.name,
            test["tcId"],
            test["reason"]
        );
    }
}

pub(super) fn signatures_of_wycheproof<P: MlDsaParams>(vectors: &MlDsaVectors) {
    let count = wycheproof_where_applicable(vectors.name, &published(vectors.wycheproof_signatures), |group, test| {
        // A test that gives only mu is for an interface this crate does not have.
        let message = test.get("msg").map(hex)?;
        let seed = hex(&group["privateSeed"]);
        let context = test.get("ctx").map(hex).unwrap_or_default();
        let randomness = test.get("rnd").map_or_else(|| DETERMINISTIC_RND.to_vec(), hex);
        let mut signature = vec![0; vectors.signature];
        let signed = mldsa::sign_with_context::<P>(&seed, &[&message], &context, &randomness, &mut signature);
        if signed.is_err() {
            return Some(false);
        }
        let (mut private, mut public) = ([0; mldsa::SEED_LENGTH], vec![0; vectors.public_key]);
        mldsa::key_pair::<P>(&seed, &mut private, &mut public).unwrap();
        Some(signature == hex(&test["sig"]) && public == hex(&group["publicKey"]))
    });
    assert!(count > 0);
}

pub(super) fn verification_of_wycheproof<P: MlDsaParams>(vectors: &MlDsaVectors) {
    let count =
        wycheproof_where_applicable(vectors.name, &published(vectors.wycheproof_verification), |group, test| {
            let context = test.get("ctx").map(hex).unwrap_or_default();
            Some(
                mldsa::verify_with_context::<P>(
                    &hex(&group["publicKey"]),
                    &[&hex(&test["msg"])],
                    &context,
                    &hex(&test["sig"]),
                )
                .is_ok(),
            )
        });
    assert!(count > 0);
}

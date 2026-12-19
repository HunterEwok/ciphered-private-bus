// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The provider of suite 0x0003 against the vectors of its primary sources
//! (`crates/cpb/testdata/sources/`): ACVP of NIST and Project Wycheproof for ML-DSA-65 and
//! ML-DSA-87. Its key encapsulation, authenticated encryption and hash are those of suite 0x0002
//! and are checked there.

#![cfg(feature = "suite-0x0003")]

use ml_dsa::{MlDsa65, MlDsa87};

use super::unit_mldsa::{self, MlDsaVectors, acvp_tests};
use super::unit_support::hex_value as hex;
use super::{CryptoError, Signer, SuiteCrypto, mldsa, suite_crypto};
use crate::codec::CipherSuite;

const SUITE: CipherSuite = CipherSuite::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256;

/// Bytes of a public key and of a signature (FIPS 204, Section 4, Table 2).
const MLDSA_65_PUBLIC_KEY: usize = 1952;
const MLDSA_65_SIGNATURE: usize = 3309;
const MLDSA_87_PUBLIC_KEY: usize = 2592;
const MLDSA_87_SIGNATURE: usize = 4627;

const MLDSA_65: MlDsaVectors = MlDsaVectors {
    name: "ML-DSA-65",
    public_key: MLDSA_65_PUBLIC_KEY,
    signature: MLDSA_65_SIGNATURE,
    acvp_key_generation: include_str!("../../testdata/sources/acvp-ml-dsa-65-keygen.json"),
    acvp_signatures: include_str!("../../testdata/sources/acvp-ml-dsa-65-siggen-pure.json"),
    acvp_verification: include_str!("../../testdata/sources/acvp-ml-dsa-65-sigver-pure.json"),
    wycheproof_signatures: include_str!("../../testdata/sources/mldsa_65_sign_seed_test.json"),
    wycheproof_verification: include_str!("../../testdata/sources/mldsa_65_verify_test.json"),
};

const MLDSA_87: MlDsaVectors = MlDsaVectors {
    name: "ML-DSA-87",
    public_key: MLDSA_87_PUBLIC_KEY,
    signature: MLDSA_87_SIGNATURE,
    acvp_key_generation: include_str!("../../testdata/sources/acvp-ml-dsa-87-keygen.json"),
    acvp_signatures: include_str!("../../testdata/sources/acvp-ml-dsa-87-siggen-pure.json"),
    acvp_verification: include_str!("../../testdata/sources/acvp-ml-dsa-87-sigver-pure.json"),
    wycheproof_signatures: include_str!("../../testdata/sources/mldsa_87_sign_seed_test.json"),
    wycheproof_verification: include_str!("../../testdata/sources/mldsa_87_verify_test.json"),
};

fn crypto() -> &'static dyn SuiteCrypto {
    suite_crypto(SUITE).unwrap()
}

#[test]
fn mldsa_65_of_acvp() {
    unit_mldsa::key_generation_of_acvp::<MlDsa65>(&MLDSA_65);
    unit_mldsa::signatures_of_acvp::<MlDsa65>(&MLDSA_65);
    unit_mldsa::verification_of_acvp::<MlDsa65>(&MLDSA_65);
}

#[test]
fn mldsa_65_of_wycheproof() {
    unit_mldsa::signatures_of_wycheproof::<MlDsa65>(&MLDSA_65);
    unit_mldsa::verification_of_wycheproof::<MlDsa65>(&MLDSA_65);
}

#[test]
fn mldsa_87_of_acvp() {
    unit_mldsa::key_generation_of_acvp::<MlDsa87>(&MLDSA_87);
    unit_mldsa::signatures_of_acvp::<MlDsa87>(&MLDSA_87);
    unit_mldsa::verification_of_acvp::<MlDsa87>(&MLDSA_87);
}

#[test]
fn mldsa_87_of_wycheproof() {
    unit_mldsa::signatures_of_wycheproof::<MlDsa87>(&MLDSA_87);
    unit_mldsa::verification_of_wycheproof::<MlDsa87>(&MLDSA_87);
}

/// The device key of the suite is ML-DSA-65 and the owner key ML-DSA-87; each signature is
/// hedged, verifies over the whole message only, and refuses randomness of another length.
#[test]
fn each_signer_has_its_parameter_set_and_hedged_signatures() {
    let crypto = crypto();
    let lengths = crypto.private_lengths();
    let message: &[&[u8]] = &[b"signature content", b" in two parts"];
    for (signer, vectors) in [(Signer::Device, MLDSA_65), (Signer::Owner, MLDSA_87)] {
        let (_, test) = acvp_tests(vectors.acvp_key_generation).swap_remove(0);
        let sizes = lengths.signature(signer);
        assert_eq!((sizes.private_key, sizes.candidate), (mldsa::SEED_LENGTH, mldsa::SEED_LENGTH));
        let (mut private, mut public) = (vec![0; sizes.private_key], vec![0; vectors.public_key]);
        crypto.signature_key_pair(signer, &hex(&test["seed"]), &mut private, &mut public).unwrap();
        assert_eq!(public, hex(&test["pk"]), "{}", vectors.name);
        let (mut first, mut second) = (vec![0; vectors.signature], vec![0; vectors.signature]);
        crypto.sign(signer, &private, message, &vec![4; sizes.randomness], &mut first).unwrap();
        crypto.sign(signer, &private, message, &vec![5; sizes.randomness], &mut second).unwrap();
        assert_ne!(first, second);
        for signature in [&first, &second] {
            assert_eq!(crypto.verify(signer, &public, message, signature), Ok(()));
            assert_eq!(crypto.verify(signer, &public, &[b"signature content"], signature), Err(CryptoError::Verify));
        }
        assert_eq!(
            crypto.sign(signer, &private, message, &vec![4; sizes.randomness.checked_add(1).unwrap()], &mut first),
            Err(CryptoError::Length)
        );
    }
}

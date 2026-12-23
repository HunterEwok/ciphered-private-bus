// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The provider of suite 0x0003: each signer has its parameter set of ML-DSA and signs hedged;
//! built with the cfg `cpb_published_vectors`, ML-DSA-65 and ML-DSA-87 against ACVP of NIST and
//! Project Wycheproof (`crates/cpb/testdata/sources.txt`). Its key encapsulation, authenticated
//! encryption and hash are those of suite 0x0002 and are checked there.

#![cfg(feature = "suite-0x0003")]

use super::{CryptoError, Signer, SuiteCrypto, mldsa, suite_crypto};
use crate::codec::CipherSuite;

const SUITE: CipherSuite = CipherSuite::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256;

/// Bytes of a public key and of a signature of ML-DSA-65 and ML-DSA-87 (FIPS 204, Section 4,
/// Table 2).
const MLDSA_65_PUBLIC_KEY: usize = 1952;
const MLDSA_65_SIGNATURE: usize = 3309;
const MLDSA_87_PUBLIC_KEY: usize = 2592;
const MLDSA_87_SIGNATURE: usize = 4627;

/// Bytes that fill the seed of a signing key and the randomness of two signatures: any values
/// serve, and the two signatures differ only by their randomness.
const SEED_BYTE: u8 = 3;
const FIRST_RANDOMNESS_BYTE: u8 = 4;
const SECOND_RANDOMNESS_BYTE: u8 = 5;

fn crypto() -> &'static dyn SuiteCrypto {
    suite_crypto(SUITE).unwrap()
}

/// The device key of the suite is ML-DSA-65 and the owner key ML-DSA-87, by the lengths of their
/// keys and signatures; each signature is hedged, verifies over the whole message only, and
/// refuses randomness of another length.
#[test]
fn each_signer_has_its_parameter_set_and_hedged_signatures() {
    let crypto = crypto();
    let lengths = crypto.private_lengths();
    let message: &[&[u8]] = &[b"signature content", b" in two parts"];
    for (signer, public_length, signature_length) in [
        (Signer::Device, MLDSA_65_PUBLIC_KEY, MLDSA_65_SIGNATURE),
        (Signer::Owner, MLDSA_87_PUBLIC_KEY, MLDSA_87_SIGNATURE),
    ] {
        let sizes = lengths.signature(signer);
        assert_eq!((sizes.private_key, sizes.candidate), (mldsa::SEED_LENGTH, mldsa::SEED_LENGTH));
        let (mut private, mut public) = (vec![0; sizes.private_key], vec![0; public_length]);
        crypto.signature_key_pair(signer, &vec![SEED_BYTE; sizes.candidate], &mut private, &mut public).unwrap();
        let (mut first, mut second) = (vec![0; signature_length], vec![0; signature_length]);
        crypto.sign(signer, &private, message, &vec![FIRST_RANDOMNESS_BYTE; sizes.randomness], &mut first).unwrap();
        crypto.sign(signer, &private, message, &vec![SECOND_RANDOMNESS_BYTE; sizes.randomness], &mut second).unwrap();
        assert_ne!(first, second);
        // Hedged (FIPS 204, Algorithm 2): the randomness is `rnd`, the only random input, which
        // the algorithm mixes with the key and the message; the same randomness signs the same
        // message the same way.
        let mut again = vec![0; signature_length];
        crypto.sign(signer, &private, message, &vec![FIRST_RANDOMNESS_BYTE; sizes.randomness], &mut again).unwrap();
        assert_eq!(again, first);
        for signature in [&first, &second] {
            assert_eq!(crypto.verify(signer, &public, message, signature), Ok(()));
            assert_eq!(crypto.verify(signer, &public, &[b"signature content"], signature), Err(CryptoError::Verify));
        }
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
    use super::super::mldsa::{MlDsa65, MlDsa87};

    use super::super::unit_mldsa::{self, MLDSA_87, MlDsaVectors};
    use super::super::unit_support::hex_value as hex;
    use super::*;

    const MLDSA_65: MlDsaVectors = MlDsaVectors {
        name: "ML-DSA-65",
        public_key: MLDSA_65_PUBLIC_KEY,
        signature: MLDSA_65_SIGNATURE,
        wycheproof_signatures: "mldsa_65_sign_seed_test.json",
        wycheproof_verification: "mldsa_65_verify_test.json",
    };

    #[test]
    fn mldsa_65_of_acvp() {
        unit_mldsa::acvp_of::<MlDsa65>(&MLDSA_65);
    }

    #[test]
    fn mldsa_65_of_wycheproof() {
        unit_mldsa::wycheproof_of::<MlDsa65>(&MLDSA_65);
    }

    #[test]
    fn mldsa_87_of_acvp() {
        unit_mldsa::acvp_of::<MlDsa87>(&MLDSA_87);
    }

    #[test]
    fn mldsa_87_of_wycheproof() {
        unit_mldsa::wycheproof_of::<MlDsa87>(&MLDSA_87);
    }

    /// The keys of each signer are those that ACVP gives for the seed of its parameter set.
    #[test]
    fn each_signer_makes_the_keys_of_acvp() {
        let crypto = crypto();
        for (signer, vectors) in [(Signer::Device, MLDSA_65), (Signer::Owner, MLDSA_87)] {
            let (_, test) = vectors.acvp_key_generation().swap_remove(0);
            let (mut private, mut public) = (vec![0; mldsa::SEED_LENGTH], vec![0; vectors.public_key]);
            crypto.signature_key_pair(signer, &hex(&test["seed"]), &mut private, &mut public).unwrap();
            assert_eq!(public, hex(&test["pk"]), "{}", vectors.name);
        }
    }
}

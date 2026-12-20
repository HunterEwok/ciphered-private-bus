// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `sm2_sm4gcm`.

use sm2::dsa::signature::hazmat::PrehashVerifier;
use sm2::dsa::{Signature, VerifyingKey};
use sm2::elliptic_curve::Group;
use sm2::elliptic_curve::bigint::Reduce;
use sm2::elliptic_curve::point::AffineCoordinates;
use sm2::{FieldBytes, ProjectivePoint, PublicKey, Scalar};

use super::super::unit_support::hex;
use super::super::{CryptoError, Signer, SuiteCrypto};
use super::{DISTINGUISHING_IDENTIFIER, SCALAR_LENGTH, SIGNATURE_LENGTH, SIGNATURE_RANDOMNESS, SUITE};
use super::{private_scalar, sign_digest};
use crate::crypto::sm3_sm4gcm::sm3;

/// The private key of the tests, as a candidate: any scalar serves.
const PRIVATE_KEY_BYTE: u8 = 3;
/// `k`, the x coordinate of `k G`, and the digests `e` for which `r = e + x1 mod n` is zero or
/// `n - k`: computed outside the crate with affine formulas over curveSM2 of GB/T 32918.5.
const K: &str = "0000000000000000000000000000000000000000000000000000000001234567";
const K_TIMES_BASE_X: &str = "63cb2de872e5dd595a57aae8b62bd596ff0ddc528dbd474ffc42b4e88a46eff3";
const DIGEST_FOR_R_ZERO: &str = "9c34d2168d1a22a6a5a8551749d42a6872f603189408bddb57793f20af8e5130";
const DIGEST_FOR_R_PLUS_K_N: &str = "9c34d2168d1a22a6a5a8551749d42a6872f603189408bddb57793f20ae6b0bc9";
/// The order n of curveSM2 less one and less two (GB/T 32918.5): a signing key is at most n - 2.
const ORDER_LESS_ONE: &str = "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54122";
const ORDER_LESS_TWO: &str = "fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54121";
/// Signatures with as many different `k`, each checked by the verifier of the crate.
const RANDOM_SIGNATURES: u32 = 4096;

/// The randomness that gives `k` itself: its upper half is zero.
fn randomness_of(k: &[u8]) -> Vec<u8> {
    let mut randomness = vec![0; SIGNATURE_RANDOMNESS];
    randomness[SIGNATURE_RANDOMNESS - SCALAR_LENGTH..].copy_from_slice(k);
    randomness
}

/// The 32 bytes of a hexadecimal string.
fn field_bytes(text: &str) -> FieldBytes {
    let bytes: [u8; SCALAR_LENGTH] = hex(text).try_into().unwrap();
    bytes.into()
}

/// The digest one above `digest`.
fn next(digest: &FieldBytes) -> FieldBytes {
    <Scalar as Reduce<FieldBytes>>::reduce(digest).add(&Scalar::ONE).to_bytes()
}

#[test]
fn r_of_zero_and_r_plus_k_of_n_give_no_signature() {
    let k = hex(K);
    let k_scalar = <Scalar as Reduce<FieldBytes>>::reduce(&field_bytes(K));
    let point = <ProjectivePoint as Group>::mul_by_generator(&k_scalar).to_affine();
    assert_eq!(point.x().to_vec(), hex(K_TIMES_BASE_X), "the outside computation is of this curve");
    let private = private_scalar(&[PRIVATE_KEY_BYTE; SCALAR_LENGTH]).unwrap();
    let key = VerifyingKey::new(DISTINGUISHING_IDENTIFIER, PublicKey::from_secret_scalar(&private)).unwrap();
    let randomness = randomness_of(&k);
    let mut signature = [0; SIGNATURE_LENGTH];
    for edge in [DIGEST_FOR_R_ZERO, DIGEST_FOR_R_PLUS_K_N] {
        let digest = field_bytes(edge);
        assert_eq!(sign_digest(&private, &digest, &randomness, &mut signature), Err(CryptoError::Sign), "{edge}");
        // The next digest signs, and the crate verifies it.
        let digest = next(&digest);
        sign_digest(&private, &digest, &randomness, &mut signature).unwrap();
        key.verify_prehash(&digest, &Signature::from_slice(&signature).unwrap()).unwrap();
    }
}

#[test]
fn signatures_with_many_k_verify_with_the_crate() {
    let crypto: &dyn SuiteCrypto = &SUITE;
    let sizes = crypto.private_lengths().signature(Signer::Device);
    let (mut private, mut public) = (vec![0; sizes.private_key], vec![0; crypto.suite().lengths().device_key]);
    crypto.signature_key_pair(Signer::Device, &[PRIVATE_KEY_BYTE; SCALAR_LENGTH], &mut private, &mut public).unwrap();
    let message: &[&[u8]] = &[b"signature content"];
    let mut signature = [0; SIGNATURE_LENGTH];
    for draw in 0..RANDOM_SIGNATURES {
        let counter = draw.to_be_bytes();
        let randomness = [sm3(&[b"upper", &counter]), sm3(&[b"lower", &counter])].concat();
        assert_eq!(randomness.len(), sizes.randomness);
        crypto.sign(Signer::Device, &private, message, &randomness, &mut signature).unwrap();
        assert_eq!(crypto.verify(Signer::Device, &public, message, &signature), Ok(()), "draw {draw}");
    }
}

#[test]
fn a_signing_key_of_n_less_one_is_not_a_key_and_n_less_two_signs() {
    let crypto: &dyn SuiteCrypto = &SUITE;
    let sizes = crypto.private_lengths().signature(Signer::Device);
    let (mut private, mut public) = (vec![0; sizes.private_key], vec![0; crypto.suite().lengths().device_key]);
    let message: &[&[u8]] = &[b"signature content"];
    let randomness = vec![PRIVATE_KEY_BYTE; sizes.randomness];
    let mut signature = [0; SIGNATURE_LENGTH];
    let last = hex(ORDER_LESS_ONE);
    assert_eq!(crypto.signature_key_pair(Signer::Device, &last, &mut private, &mut public), Err(CryptoError::NotAKey));
    assert_eq!(crypto.sign(Signer::Device, &last, message, &randomness, &mut signature), Err(CryptoError::Encoding));
    crypto.signature_key_pair(Signer::Device, &hex(ORDER_LESS_TWO), &mut private, &mut public).unwrap();
    crypto.sign(Signer::Device, &private, message, &randomness, &mut signature).unwrap();
    assert_eq!(crypto.verify(Signer::Device, &public, message, &signature), Ok(()));
}

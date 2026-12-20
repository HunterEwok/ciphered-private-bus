// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The provider of suite 0x0006 against the examples of its primary sources, in
//! `crates/cpb/testdata/vectors-a79b218/sources/`: SM3 (`sm3.json`), `Z_A` and the message digest
//! of an SM2 signature (`sm2.json`) and SM4-GCM (`rfc8998.json`); and, built with the cfg
//! `cpb_published_vectors`, Project Wycheproof for SM4-GCM and HMAC-SM3
//! (`crates/cpb/testdata/sources.txt`).
//!
//! The example signature of `sm2.json` is on a test curve of GB/T 32918, which the `sm2` crate does
//! not have, so its `r` and `s` are not reproduced here: every signature of the suite is checked
//! by the verifier of the `sm2` crate instead, and so are the signatures of the vectors of the bus for the suite.

#![cfg(feature = "suite-0x0006")]

use serde_json::Value;

use super::sm2_sm4gcm::{DISTINGUISHING_IDENTIFIER, identity_hash};
use super::sm3_sm4gcm::sm3;
use super::unit_support::{hex, hex_value, source};
use super::{CryptoError, Signer, SuiteCrypto, suite_crypto};
use crate::codec::CipherSuite;

const SUITE: CipherSuite = CipherSuite::Sm2Sm4GcmSm3;

/// Bytes of an SM3 output, of an SM4-GCM tag, of a curveSM2 scalar and uncompressed point, and of
/// a signature.
const HASH: usize = 32;
const TAG: usize = 16;
const SCALAR: usize = 32;
const POINT: usize = 65;
const SIGNATURE: usize = 64;
/// Bytes of the randomness of a signature: twice those of a scalar, reduced modulo `n`.
const SIGNATURE_RANDOMNESS: usize = 2 * SCALAR;
/// Hexadecimal digits of a number of a 256-bit curve.
const DIGITS_256: usize = 64;

/// Bytes that fill the seed of a signing key and the randomness of two signatures: any values
/// serve, and the two signatures differ only by their randomness.
const SEED_BYTE: u8 = 3;
const FIRST_RANDOMNESS_BYTE: u8 = 4;
const SECOND_RANDOMNESS_BYTE: u8 = 5;

fn crypto() -> &'static dyn SuiteCrypto {
    suite_crypto(SUITE).unwrap()
}

fn cases(text: &str) -> Vec<Value> {
    source(text)["cases"].as_array().unwrap().clone()
}

/// The 32 big-endian bytes of a hexadecimal number of a source.
fn number(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap().trim_start_matches('0');
    assert!(text.len() <= DIGITS_256);
    hex(&format!("{text:0>DIGITS_256$}"))
}

/// The examples of SM3 in the draft of its standard, Appendices A and B.
#[test]
fn sm3_of_its_examples() {
    let crypto = crypto();
    for case in cases(include_str!("../../testdata/vectors-a79b218/sources/sm3.json")) {
        let mut out = [0; HASH];
        crypto.hash(&[&hex_value(&case["message"])], &mut out).unwrap();
        assert_eq!(out.to_vec(), hex_value(&case["digest"]), "{}", case["section"]);
    }
}

/// The example of `AEAD_SM4_GCM` in RFC 8998, Appendix A.1: sealed, opened back, and refused with
/// one bit of the tag changed.
#[test]
fn sm4_gcm_of_rfc_8998() {
    let crypto = crypto();
    for case in cases(include_str!("../../testdata/vectors-a79b218/sources/rfc8998.json")) {
        let (key, nonce, aad) = (hex_value(&case["key"]), hex_value(&case["nonce"]), hex_value(&case["aad"]));
        let plaintext = hex_value(&case["plaintext"]);
        let sealed = [hex_value(&case["ciphertext"]), hex_value(&case["tag"])].concat();
        let mut buffer = [plaintext.clone(), vec![0; TAG]].concat();
        crypto.aead_seal(&key, &nonce, &aad, &mut buffer).unwrap();
        assert_eq!(buffer, sealed);
        crypto.aead_open(&key, &nonce, &aad, &mut buffer).unwrap();
        assert_eq!(buffer[..plaintext.len()], plaintext);
        let mut broken = sealed.clone();
        if let Some(last) = broken.last_mut() {
            *last ^= 1;
        }
        assert_eq!(crypto.aead_open(&key, &nonce, &aad, &mut broken), Err(CryptoError::Open));
        assert_eq!(broken[..plaintext.len()], sealed[..plaintext.len()], "a failed open keeps the ciphertext");
    }
}

/// `Z_A` and `e = SM3(Z_A || M)` of the example signature of GB/T 32918.2 in the SM2 draft,
/// Appendix A.2: the identity hash takes the identifier, the curve and the public key as the
/// standard orders them.
#[test]
fn identity_hash_of_the_sm2_example() {
    for case in cases(include_str!("../../testdata/vectors-a79b218/sources/sm2.json")) {
        let [a, b, generator_x, generator_y] =
            ["a", "b", "generator_x", "generator_y"].map(|field| number(&case[field]));
        let z = identity_hash(
            &hex_value(&case["identifier"]),
            [&a, &b, &generator_x, &generator_y],
            &number(&case["public_x"]),
            &number(&case["public_y"]),
        )
        .unwrap();
        assert_eq!(z.to_vec(), number(&case["z"]));
        let digest = sm3(&[&z, &hex_value(&case["message"])]);
        assert_eq!(digest.to_vec(), number(&case["digest"]));
    }
}

/// Both signers: a key pair from a candidate, two signatures with different randomness that differ
/// and that the verifier of the `sm2` crate accepts, which also checks `Z_A` with the identifier
/// of the suite and the curve of the crate; refusals of a wrong message, of a compressed or off-curve
/// key, of a zero scalar and of a zero signature.
#[test]
fn both_signers_sign_and_verify() {
    const COMPRESSED_POINT_EVEN: u8 = 0x02;
    let crypto = crypto();
    let lengths = crypto.private_lengths();
    assert_eq!(DISTINGUISHING_IDENTIFIER, "1234567812345678");
    let message: &[&[u8]] = &[b"signature ", b"content"];
    for signer in [Signer::Device, Signer::Owner] {
        let sizes = lengths.signature(signer);
        assert_eq!((sizes.private_key, sizes.randomness), (SCALAR, SIGNATURE_RANDOMNESS));
        let (mut private, mut public) = (vec![0; sizes.private_key], vec![0; POINT]);
        crypto.signature_key_pair(signer, &vec![SEED_BYTE; sizes.candidate], &mut private, &mut public).unwrap();
        let (mut first, mut second) = ([0; SIGNATURE], [0; SIGNATURE]);
        crypto.sign(signer, &private, message, &vec![FIRST_RANDOMNESS_BYTE; sizes.randomness], &mut first).unwrap();
        crypto.sign(signer, &private, message, &vec![SECOND_RANDOMNESS_BYTE; sizes.randomness], &mut second).unwrap();
        assert_ne!(first, second);
        assert_eq!(crypto.verify(signer, &public, message, &first), Ok(()));
        assert_eq!(crypto.verify(signer, &public, &[b"signature content"], &second), Ok(()), "parts are concatenated");
        assert_eq!(crypto.verify(signer, &public, &[b"another"], &second), Err(CryptoError::Verify));
        let mut compressed = public[..=SCALAR].to_vec();
        compressed[0] = COMPRESSED_POINT_EVEN;
        assert!(crypto.verify(signer, &compressed, message, &first).is_err());
        let mut off_curve = public.clone();
        off_curve[POINT - 1] ^= 1;
        assert_eq!(crypto.verify(signer, &off_curve, message, &first), Err(CryptoError::Encoding));
        let zero = vec![0; sizes.candidate];
        assert_eq!(crypto.signature_key_pair(signer, &zero, &mut private, &mut public), Err(CryptoError::NotAKey));
        assert_eq!(
            crypto.sign(signer, &zero, message, &vec![FIRST_RANDOMNESS_BYTE; sizes.randomness], &mut first),
            Err(CryptoError::Encoding)
        );
        assert!(crypto.verify(signer, &public, message, &[0; SIGNATURE]).is_err());
    }
}

/// `DeriveKeyPair` gives a scalar and its public key; `Encap` and `Decap` agree; a key off the
/// curve is refused.
#[test]
fn key_encapsulation_round_trip() {
    const KEM_SEED_BYTE: u8 = 7;
    const RANDOMNESS_BYTE: u8 = 9;
    let crypto = crypto();
    let lengths = crypto.private_lengths();
    let (mut private, mut public) = ([0; SCALAR], [0; POINT]);
    crypto.kem_derive_key_pair(&vec![KEM_SEED_BYTE; lengths.kem_seed], &mut private, &mut public).unwrap();
    let (mut signing_private, mut expected) = ([0; SCALAR], [0; POINT]);
    crypto.signature_key_pair(Signer::Device, &private, &mut signing_private, &mut expected).unwrap();
    assert_eq!(public, expected, "the public key of the derived scalar");
    let (mut sent, mut received, mut enc) = ([0; HASH], [0; HASH], [0; POINT]);
    let randomness = vec![RANDOMNESS_BYTE; lengths.kem_encapsulation_randomness];
    crypto.kem_encap(&public, &randomness, &mut sent, &mut enc).unwrap();
    crypto.kem_decap(&enc, &private, &public, &mut received).unwrap();
    assert_eq!(sent, received);
    let mut off_curve = public;
    off_curve[POINT - 1] ^= 1;
    assert_eq!(crypto.kem_encap(&off_curve, &randomness, &mut sent, &mut enc), Err(CryptoError::Encoding));
    let mut off_curve_enc = enc;
    off_curve_enc[POINT - 1] ^= 1;
    assert_eq!(crypto.kem_decap(&off_curve_enc, &private, &public, &mut received), Err(CryptoError::Decap));
}

/// The tests that read files of Project Wycheproof.
#[cfg(cpb_published_vectors)]
mod published {
    use super::super::unit_support::{published, wycheproof_where_applicable};
    use super::{HASH, TAG, crypto, hex};

    /// The sizes of `AEAD_SM4_GCM` in bits: key, nonce and tag (RFC 8998, Section 3.5.1).
    const SM4_KEY_BITS: u64 = 128;
    const GCM_NONCE_BITS: u64 = 96;
    const GCM_TAG_BITS: u64 = 128;
    /// Bits in a byte, for the tag sizes of the HMAC file.
    const BITS_PER_BYTE: usize = 8;

    #[test]
    fn sm4_gcm_of_wycheproof() {
        let count = wycheproof_where_applicable("SM4-GCM", &published("sm4_gcm_test.json"), |group, test| {
            let sizes = (group["keySize"].as_u64(), group["ivSize"].as_u64(), group["tagSize"].as_u64());
            if sizes != (Some(SM4_KEY_BITS), Some(GCM_NONCE_BITS), Some(GCM_TAG_BITS)) {
                return None;
            }
            let (key, nonce, aad, message) = (
                hex(test["key"].as_str().unwrap()),
                hex(test["iv"].as_str().unwrap()),
                hex(test["aad"].as_str().unwrap()),
                hex(test["msg"].as_str().unwrap()),
            );
            let mut sealed = hex(test["ct"].as_str().unwrap());
            sealed.extend(hex(test["tag"].as_str().unwrap()));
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
    fn hmac_sm3_of_wycheproof() {
        let count = wycheproof_where_applicable("HMAC-SM3", &published("hmac_sm3_test.json"), |group, test| {
            let tag_bits = usize::try_from(group["tagSize"].as_u64().unwrap()).unwrap();
            let tag_bytes = tag_bits.checked_div(BITS_PER_BYTE).unwrap();
            let mut tag = [0; HASH];
            crypto()
                .hmac(&hex(test["key"].as_str().unwrap()), &[&hex(test["msg"].as_str().unwrap())], &mut tag)
                .unwrap();
            let expected = hex(test["tag"].as_str().unwrap());
            Some(expected.len() == tag_bytes && tag[..tag_bytes] == expected[..])
        });
        assert!(count > 0);
    }
}

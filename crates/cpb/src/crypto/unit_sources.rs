// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The provider of suite 0x0001 against the vectors of its primary sources
//! (`crates/cpb/testdata/sources/`): Project Wycheproof for ECDSA, ECDH, ChaCha20-Poly1305,
//! HKDF-SHA256 and HMAC-SHA256, and RFC 9180 for DHKEM(P-256, HKDF-SHA256) and HPKE.
//!
//! Wycheproof marks each test valid, invalid or acceptable. A valid test must pass and an invalid
//! one must fail; an acceptable one may do either, and the count of those that pass is printed.

#![cfg(feature = "suite-0x0001")]

use serde_json::Value;

use super::hpke::HpkeContext;
use super::p256_chacha20poly1305::diffie_hellman;
use super::{CryptoError, Signer, SuiteCrypto, suite_crypto};
use crate::codec::CipherSuite;

const SUITE: CipherSuite = CipherSuite::P256ChaCha20Poly1305Sha256;

fn crypto() -> &'static dyn SuiteCrypto {
    suite_crypto(SUITE).unwrap()
}

fn hex(value: &Value) -> Vec<u8> {
    super::unit_support::hex(value.as_str().unwrap())
}

/// Bytes of a scalar of P-256 and of the output of SHA-256.
const SCALAR: usize = 32;
/// Bytes of an uncompressed point of P-256.
const POINT: usize = 65;
/// Bytes of a signature of suite 0x0001.
const SIGNATURE: usize = 64;
/// Bytes of a ChaCha20-Poly1305 key, nonce and tag.
const AEAD_KEY: usize = 32;
const AEAD_NONCE: usize = 12;
const TAG: usize = 16;
/// Bits in a byte, for the tag sizes of Wycheproof.
const BITS_PER_BYTE: usize = 8;
/// The first byte of an uncompressed point.
const UNCOMPRESSED_POINT: u8 = 0x04;
/// Blocks of output of HKDF-SHA256 at most (RFC 5869, Section 2.3).
const MAX_EXPAND_BLOCKS: usize = 255;
/// The four vectors of RFC 9180 with mode 0, KEM 0x0010 and KDF 0x0001: one per AEAD.
const HPKE_VECTORS: usize = 4;
fn source(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// What a Wycheproof test expects.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Expected {
    Valid,
    Invalid,
    Acceptable,
}

fn expected(test: &Value) -> Expected {
    match test["result"].as_str().unwrap() {
        "valid" => Expected::Valid,
        "invalid" => Expected::Invalid,
        other => {
            assert_eq!(other, "acceptable", "unknown result");
            Expected::Acceptable
        }
    }
}

/// Checks every test of a Wycheproof file with `passes`, and returns how many tests there were.
fn wycheproof(name: &str, text: &str, passes: impl Fn(&Value, &Value) -> bool) -> usize {
    let file = source(text);
    let mut count: usize = 0;
    let mut acceptable_passed: usize = 0;
    for group in file["testGroups"].as_array().unwrap() {
        for test in group["tests"].as_array().unwrap() {
            let outcome = passes(group, test);
            match expected(test) {
                Expected::Valid => assert!(outcome, "{name} test {} must pass", test["tcId"]),
                Expected::Invalid => assert!(!outcome, "{name} test {} must fail", test["tcId"]),
                Expected::Acceptable => {
                    acceptable_passed = acceptable_passed.checked_add(usize::from(outcome)).unwrap();
                }
            }
            count = count.checked_add(1).unwrap();
        }
    }
    println!("{name}: {count} tests, acceptable that passed: {acceptable_passed}");
    count
}

#[test]
fn ecdsa_p256_sha256_of_wycheproof() {
    let count = wycheproof(
        "ECDSA P-256",
        include_str!("../../testdata/sources/ecdsa_secp256r1_sha256_p1363_test.json"),
        |group, test| {
            let public = hex(&group["publicKey"]["uncompressed"]);
            let message = hex(&test["msg"]);
            let signature = hex(&test["sig"]);
            crypto().verify(Signer::Device, &public, &[&message], &signature).is_ok()
        },
    );
    assert!(count > 0);
}

#[test]
fn ecdh_p256_of_wycheproof() {
    let count =
        wycheproof("ECDH P-256", include_str!("../../testdata/sources/ecdh_secp256r1_ecpoint_test.json"), |_, test| {
            // The private key is a big-endian number; the provider takes it as 32 bytes.
            let mut private = hex(&test["private"]);
            while private.len() > SCALAR && private[0] == 0 {
                private.remove(0);
            }
            let mut padded = vec![0; SCALAR.saturating_sub(private.len())];
            padded.extend(private);
            let mut shared = [0; SCALAR];
            diffie_hellman(&padded, &hex(&test["public"]), &mut shared).is_ok()
                && shared.to_vec() == hex(&test["shared"])
        });
    assert!(count > 0);
}

#[test]
fn chacha20_poly1305_of_wycheproof() {
    let count = wycheproof(
        "ChaCha20-Poly1305",
        include_str!("../../testdata/sources/chacha20_poly1305_test.json"),
        |_, test| {
            let key = hex(&test["key"]);
            let nonce = hex(&test["iv"]);
            let aad = hex(&test["aad"]);
            let message = hex(&test["msg"]);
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
            opens
        },
    );
    assert!(count > 0);
}

#[test]
fn hkdf_sha256_of_wycheproof() {
    let count = wycheproof("HKDF-SHA256", include_str!("../../testdata/sources/hkdf_sha256_test.json"), |_, test| {
        let mut prk = [0; SCALAR];
        crypto().hkdf_extract(&hex(&test["salt"]), &[&hex(&test["ikm"])], &mut prk).unwrap();
        let size = usize::try_from(test["size"].as_u64().unwrap()).unwrap();
        let mut okm = vec![0; size];
        crypto().hkdf_expand(&prk, &[&hex(&test["info"])], &mut okm).is_ok() && okm == hex(&test["okm"])
    });
    assert!(count > 0);
}

#[test]
fn hmac_sha256_of_wycheproof() {
    let count =
        wycheproof("HMAC-SHA256", include_str!("../../testdata/sources/hmac_sha256_test.json"), |group, test| {
            let tag_bytes =
                usize::try_from(group["tagSize"].as_u64().unwrap()).unwrap().checked_div(BITS_PER_BYTE).unwrap();
            let mut tag = [0; SCALAR];
            crypto().hmac(&hex(&test["key"]), &[&hex(&test["msg"])], &mut tag).unwrap();
            let expected = hex(&test["tag"]);
            expected.len() == tag_bytes && tag[..tag_bytes] == expected[..]
        });
    assert!(count > 0);
}

/// The `ChaCha20Poly1305` identifier of RFC 9180, Section 7.3, the AEAD of suite 0x0001.
const CHACHA20_POLY1305: u64 = 3;

#[test]
fn dhkem_and_hpke_of_rfc_9180() {
    let vectors = source(include_str!("../../testdata/sources/hpke-dhkem-p256-hkdf-sha256-base.json"));
    let vectors = vectors.as_array().unwrap();
    assert_eq!(vectors.len(), HPKE_VECTORS);
    let crypto = crypto();
    for vector in vectors {
        // DeriveKeyPair of both key pairs.
        for (ikm, private, public) in [("ikmE", "skEm", "pkEm"), ("ikmR", "skRm", "pkRm")] {
            let (mut sk, mut pk) = ([0; SCALAR], [0; POINT]);
            crypto.kem_derive_key_pair(&hex(&vector[ikm]), &mut sk, &mut pk).unwrap();
            assert_eq!((sk.to_vec(), pk.to_vec()), (hex(&vector[private]), hex(&vector[public])));
        }
        // Encap with the ephemeral key of the vector, then Decap.
        let (public, private) = (hex(&vector["pkRm"]), hex(&vector["skRm"]));
        let (mut shared, mut enc) = ([0; SCALAR], [0; POINT]);
        crypto.kem_encap(&public, &hex(&vector["ikmE"]), &mut shared, &mut enc).unwrap();
        assert_eq!((shared.to_vec(), enc.to_vec()), (hex(&vector["shared_secret"]), hex(&vector["enc"])));
        let mut decapsulated = [0; SCALAR];
        crypto.kem_decap(&enc, &private, &public, &mut decapsulated).unwrap();
        assert_eq!(decapsulated, shared);
        if vector["aead_id"].as_u64() != Some(CHACHA20_POLY1305) {
            continue;
        }
        // The context of each side: every message in order, and every export.
        let info = hex(&vector["info"]);
        let mut sender =
            HpkeContext::setup_base_sender(crypto, &public, &info, &hex(&vector["ikmE"]), &mut enc).unwrap();
        let mut receiver = HpkeContext::setup_base_receiver(crypto, &enc, &private, &public, &info).unwrap();
        for encryption in vector["encryptions"].as_array().unwrap() {
            let (aad, plaintext, ciphertext) =
                (hex(&encryption["aad"]), hex(&encryption["pt"]), hex(&encryption["ct"]));
            let mut buffer = plaintext.clone();
            buffer.extend([0; TAG]);
            sender.seal(crypto, &aad, &mut buffer).unwrap();
            assert_eq!(buffer, ciphertext);
            receiver.open(crypto, &aad, &mut buffer).unwrap();
            assert_eq!(buffer[..plaintext.len()], plaintext[..]);
        }
        for export in vector["exports"].as_array().unwrap() {
            let mut out = vec![0; usize::try_from(export["L"].as_u64().unwrap()).unwrap()];
            sender.export(crypto, &hex(&export["exporter_context"]), &mut out).unwrap();
            assert_eq!(out, hex(&export["exported_value"]));
        }
    }
}

#[test]
fn hedged_signatures_verify_and_differ() {
    let crypto = crypto();
    let (mut private, mut public) = ([0; SCALAR], [0; POINT]);
    crypto.signature_key_pair(Signer::Device, &[7; SCALAR], &mut private, &mut public).unwrap();
    let message: &[&[u8]] = &[b"signature content", b" in two parts"];
    let (mut first, mut second) = ([0; SIGNATURE], [0; SIGNATURE]);
    crypto.sign(Signer::Device, &private, message, &[1; SCALAR], &mut first).unwrap();
    crypto.sign(Signer::Device, &private, message, &[2; SCALAR], &mut second).unwrap();
    // Another additional input gives another k, so another signature; both verify.
    assert_ne!(first, second);
    for signature in [first, second] {
        assert_eq!(crypto.verify(Signer::Device, &public, message, &signature), Ok(()));
        assert_eq!(crypto.verify(Signer::Owner, &public, &[b"another message"], &signature), Err(CryptoError::Verify));
    }
    // A candidate that is not a scalar from 1 to n - 1 is refused: the caller draws again.
    for candidate in [[0; SCALAR], [0xFF; SCALAR]] {
        assert_eq!(
            crypto.signature_key_pair(Signer::Owner, &candidate, &mut private, &mut public),
            Err(CryptoError::NotAKey)
        );
    }
}

#[test]
fn every_length_is_checked() {
    let crypto = crypto();
    let short = |length: usize| length.checked_sub(1).unwrap();
    let long = |length: usize| length.checked_add(1).unwrap();
    assert_eq!(crypto.hash(&[b"x"], &mut vec![0; short(SCALAR)]), Err(CryptoError::Length));
    assert_eq!(
        crypto.aead_seal(&vec![0; short(AEAD_KEY)], &[0; AEAD_NONCE], &[], &mut [0; TAG]),
        Err(CryptoError::Length)
    );
    assert_eq!(
        crypto.aead_seal(&[0; AEAD_KEY], &vec![0; short(AEAD_NONCE)], &[], &mut [0; TAG]),
        Err(CryptoError::Length)
    );
    assert_eq!(
        crypto.aead_seal(&[0; AEAD_KEY], &[0; AEAD_NONCE], &[], &mut vec![0; short(TAG)]),
        Err(CryptoError::Length)
    );
    assert_eq!(crypto.aead_open(&[0; AEAD_KEY], &[0; AEAD_NONCE], &[], &mut [0; TAG]), Err(CryptoError::Open));
    let longest = MAX_EXPAND_BLOCKS.checked_mul(SCALAR).unwrap();
    assert_eq!(crypto.hkdf_expand(&[0; SCALAR], &[], &mut vec![0; longest]), Ok(()));
    assert_eq!(crypto.hkdf_expand(&[0; SCALAR], &[], &mut vec![0; long(longest)]), Err(CryptoError::OutputTooLong));
    assert_eq!(crypto.hkdf_expand(&vec![0; short(SCALAR)], &[], &mut [0; SCALAR]), Err(CryptoError::Length));
    let mut not_a_point = [0; POINT];
    not_a_point[0] = UNCOMPRESSED_POINT;
    assert_eq!(crypto.kem_decap(&not_a_point, &[1; SCALAR], &not_a_point, &mut [0; SCALAR]), Err(CryptoError::Decap));
    assert_eq!(
        crypto.kem_encap(&not_a_point, &[1; SCALAR], &mut [0; SCALAR], &mut [0; POINT]),
        Err(CryptoError::Encoding)
    );
    assert_eq!(
        crypto.kem_derive_key_pair(&vec![1; short(SCALAR)], &mut [0; SCALAR], &mut [0; POINT]),
        Err(CryptoError::Length)
    );
    assert_eq!(crypto.verify(Signer::Device, &[0; POINT], &[], &[0; SIGNATURE]), Err(CryptoError::Encoding));
}

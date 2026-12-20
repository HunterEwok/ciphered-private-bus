// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The provider of suite 0x0001 against the vectors of its primary sources: Appendix A of
//! RFC 9180 for DHKEM(P-256, HKDF-SHA256) and HPKE (`crates/cpb/testdata/vectors-a79b218/sources/`),
//! and, built with the cfg `cpb_published_vectors`, Project Wycheproof for ECDSA, ECDH,
//! ChaCha20-Poly1305, HKDF-SHA256 and HMAC-SHA256 (`crates/cpb/testdata/sources.txt`).
//!
//! Wycheproof marks each test valid, invalid or acceptable. A valid test must pass and an invalid
//! one must fail; an acceptable one may do either, and the count of those that pass is printed.

#![cfg(feature = "suite-0x0001")]

use super::hpke::HpkeContext;
use super::p256_chacha20poly1305::sign_digest;
use super::unit_support::{cases, hex_value as hex, in_two, source};
use super::{CryptoError, Signer, SuiteCrypto, suite_crypto};
use crate::codec::CipherSuite;

const SUITE: CipherSuite = CipherSuite::P256ChaCha20Poly1305Sha256;

fn crypto() -> &'static dyn SuiteCrypto {
    suite_crypto(SUITE).unwrap()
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
/// The first byte of an uncompressed point.
const UNCOMPRESSED_POINT: u8 = 0x04;
/// Blocks of output of HKDF-SHA256 at most (RFC 5869, Section 2.3).
const MAX_EXPAND_BLOCKS: usize = 255;
/// A byte with every bit set.
const ALL_BITS_SET: u8 = 0xFF;

/// Bytes that fill the seed of a signing key and the randomness of two signatures: any values
/// serve, and the two signatures differ only by their randomness.
const SEED_BYTE: u8 = 3;
const FIRST_RANDOMNESS_BYTE: u8 = 4;
const SECOND_RANDOMNESS_BYTE: u8 = 5;
#[test]
fn sha256_gives_the_digests_of_rfc_6234() {
    let crypto = crypto();
    let mut checked = 0_usize;
    for case in cases(include_str!("../../testdata/vectors-a79b218/sources/rfc6234.json")) {
        if case["hash"] != "SHA-256" {
            continue;
        }
        let repeat = usize::try_from(case["repeat"].as_u64().unwrap()).unwrap();
        let message = hex(&case["message"]).repeat(repeat);
        let mut digest = [0; SCALAR];
        crypto.hash(&in_two(&message), &mut digest).unwrap();
        assert_eq!(digest.to_vec(), hex(&case["digest"]), "test {}", case["test"]);
        checked = checked.checked_add(1).unwrap();
    }
    assert!(checked > 0);
}

#[test]
fn hmac_sha256_gives_the_codes_of_rfc_4231() {
    let crypto = crypto();
    let mut checked = 0_usize;
    for case in cases(include_str!("../../testdata/vectors-a79b218/sources/rfc4231.json")) {
        // Section 4.6 gives a code cut to its first bytes: the full code begins with them.
        let expected = hex(&case["hmac_sha256"]);
        let mut code = [0; SCALAR];
        crypto.hmac(&hex(&case["key"]), &in_two(&hex(&case["data"])), &mut code).unwrap();
        assert_eq!(code[..expected.len()], expected[..], "section {}", case["section"]);
        checked = checked.checked_add(1).unwrap();
    }
    assert!(checked > 0);
}

#[test]
fn hkdf_sha256_gives_the_test_cases_of_rfc_5869() {
    let crypto = crypto();
    let mut checked = 0_usize;
    for case in cases(include_str!("../../testdata/vectors-a79b218/sources/rfc5869.json")) {
        assert_eq!(case["hash"], "SHA-256");
        let mut prk = [0; SCALAR];
        crypto.hkdf_extract(&hex(&case["salt"]), &[&hex(&case["ikm"])], &mut prk).unwrap();
        assert_eq!(prk.to_vec(), hex(&case["prk"]), "section {}", case["section"]);
        let mut okm = vec![0; usize::try_from(case["length"].as_u64().unwrap()).unwrap()];
        // The info in two parts is the same info.
        crypto.hkdf_expand(&prk, &in_two(&hex(&case["info"])), &mut okm).unwrap();
        assert_eq!(okm, hex(&case["okm"]), "section {}", case["section"]);
        checked = checked.checked_add(1).unwrap();
    }
    assert!(checked > 0);
}

#[test]
fn chacha20_poly1305_seals_and_opens_the_example_of_rfc_8439() {
    let crypto = crypto();
    let mut checked = 0_usize;
    for case in cases(include_str!("../../testdata/vectors-a79b218/sources/rfc8439.json")) {
        let (key, nonce, aad) = (hex(&case["key"]), hex(&case["nonce"]), hex(&case["aad"]));
        let sealed = [hex(&case["ciphertext"]), hex(&case["tag"])].concat();
        let mut buffer = hex(&case["plaintext"]);
        buffer.extend_from_slice(&[0; TAG]);
        crypto.aead_seal(&key, &nonce, &aad, &mut buffer).unwrap();
        assert_eq!(buffer, sealed, "section {}", case["section"]);
        crypto.aead_open(&key, &nonce, &aad, &mut buffer).unwrap();
        let plaintext = hex(&case["plaintext"]);
        assert_eq!(buffer[..plaintext.len()], plaintext[..]);
        checked = checked.checked_add(1).unwrap();
    }
    assert!(checked > 0);
}

#[test]
fn ecdsa_gives_the_deterministic_signatures_of_rfc_6979_and_verifies_them() {
    let crypto = crypto();
    let mut checked = 0_usize;
    for case in cases(include_str!("../../testdata/vectors-a79b218/sources/rfc6979.json")) {
        assert_eq!((case["curve"].as_str(), case["hash"].as_str()), (Some("P-256"), Some("SHA-256")));
        let (private, message, signature) = (hex(&case["private_key"]), hex(&case["message"]), hex(&case["signature"]));
        // The key pair from the private key as its candidate.
        let (mut derived_private, mut public) = ([0; SCALAR], [0; POINT]);
        crypto.signature_key_pair(Signer::Device, &private, &mut derived_private, &mut public).unwrap();
        assert_eq!((derived_private.to_vec(), public.to_vec()), (private.clone(), hex(&case["public_key"])));
        // The signing of the provider, without additional data, is that of the RFC.
        let scalar = p256::NonZeroScalar::try_from(private.as_slice()).unwrap();
        let mut digest = [0; SCALAR];
        crypto.hash(&[&message], &mut digest).unwrap();
        assert_eq!(sign_digest(&scalar, &digest, &[]).to_vec(), signature, "section {}", case["section"]);
        assert_eq!(crypto.verify(Signer::Device, &public, &[&message], &signature), Ok(()));
        checked = checked.checked_add(1).unwrap();
    }
    assert!(checked > 0);
}

#[test]
fn dhkem_and_hpke_of_rfc_9180() {
    let file = source(include_str!("../../testdata/vectors-a79b218/sources/rfc9180.json"));
    let crypto = crypto();
    let cases = file["cases"].as_array().unwrap();
    let mut checked = 0_usize;
    for case in cases.iter().filter(|case| case["kind"] == "dhkem") {
        // DeriveKeyPair of both key pairs.
        for (ikm, private, public) in [("ikmE", "skEm", "pkEm"), ("ikmR", "skRm", "pkRm")] {
            let (mut sk, mut pk) = ([0; SCALAR], [0; POINT]);
            crypto.kem_derive_key_pair(&hex(&case[ikm]), &mut sk, &mut pk).unwrap();
            assert_eq!((sk.to_vec(), pk.to_vec()), (hex(&case[private]), hex(&case[public])));
        }
        // Encap with the ephemeral key of the case, then Decap.
        let (public, private) = (hex(&case["pkRm"]), hex(&case["skRm"]));
        let (mut shared, mut enc) = ([0; SCALAR], [0; POINT]);
        crypto.kem_encap(&public, &hex(&case["ikmE"]), &mut shared, &mut enc).unwrap();
        assert_eq!((shared.to_vec(), enc.to_vec()), (hex(&case["shared_secret"]), hex(&case["enc"])));
        let mut decapsulated = [0; SCALAR];
        crypto.kem_decap(&enc, &private, &public, &mut decapsulated).unwrap();
        assert_eq!(decapsulated, shared);
        checked = checked.checked_add(1).unwrap();
    }
    for case in cases.iter().filter(|case| case["kind"] == "hpke") {
        let ids = crypto.hpke_ids();
        let id = |name: &str| u16::try_from(case[name].as_u64().unwrap()).unwrap();
        assert_eq!((id("kem_id"), id("kdf_id"), id("aead_id")), (ids.kem, ids.kdf, ids.aead));
        // The receiver's context opens the messages from the first on, in order, and gives
        // every export.
        let (public, private, enc) = (hex(&case["pkRm"]), hex(&case["skRm"]), hex(&case["enc"]));
        let mut receiver =
            HpkeContext::setup_base_receiver(crypto, &enc, &private, &public, &hex(&case["info"])).unwrap();
        let mut next_in_order: u64 = 0;
        for encryption in case["encryptions"].as_array().unwrap() {
            let sequence: u64 = encryption["sequence_number"].as_str().unwrap().parse().unwrap();
            let (aad, plaintext) = (hex(&encryption["aad"]), hex(&encryption["pt"]));
            let mut buffer = hex(&encryption["ct"]);
            if sequence == next_in_order {
                receiver.open(crypto, &aad, &mut buffer).unwrap();
                next_in_order = next_in_order.checked_add(1).unwrap();
            } else {
                // A message the case gives out of order opens with its key and nonce.
                crypto.aead_open(&hex(&case["key"]), &hex(&encryption["nonce"]), &aad, &mut buffer).unwrap();
            }
            assert_eq!(buffer[..plaintext.len()], plaintext[..], "message {sequence}");
            checked = checked.checked_add(1).unwrap();
        }
        assert!(next_in_order > 0, "the receiver opened no message");
        for export in case["exports"].as_array().unwrap() {
            let length: usize = export["L"].as_str().unwrap().parse().unwrap();
            let mut out = vec![0; length];
            receiver.export(crypto, &hex(&export["exporter_context"]), &mut out).unwrap();
            assert_eq!(out, hex(&export["exported_value"]));
        }
    }
    assert!(checked > 0);
}

#[test]
fn hedged_signatures_verify_and_differ() {
    let crypto = crypto();
    let (mut private, mut public) = ([0; SCALAR], [0; POINT]);
    crypto.signature_key_pair(Signer::Device, &[SEED_BYTE; SCALAR], &mut private, &mut public).unwrap();
    let message: &[&[u8]] = &[b"signature content", b" in two parts"];
    let (mut first, mut second) = ([0; SIGNATURE], [0; SIGNATURE]);
    crypto.sign(Signer::Device, &private, message, &[FIRST_RANDOMNESS_BYTE; SCALAR], &mut first).unwrap();
    crypto.sign(Signer::Device, &private, message, &[SECOND_RANDOMNESS_BYTE; SCALAR], &mut second).unwrap();
    // Another additional input gives another k, so another signature; both verify.
    assert_ne!(first, second);
    // Hedged (RFC 6979, Section 3.6): k comes from the key, the message and the randomness. The
    // same randomness signs the same message the same way, and another message with another k,
    // so another r.
    let (mut again, mut other) = ([0; SIGNATURE], [0; SIGNATURE]);
    crypto.sign(Signer::Device, &private, message, &[FIRST_RANDOMNESS_BYTE; SCALAR], &mut again).unwrap();
    assert_eq!(again, first);
    crypto.sign(Signer::Device, &private, &[b"another message"], &[FIRST_RANDOMNESS_BYTE; SCALAR], &mut other).unwrap();
    assert_ne!(other[..SCALAR], first[..SCALAR]);
    for signature in [first, second] {
        assert_eq!(crypto.verify(Signer::Device, &public, message, &signature), Ok(()));
        assert_eq!(crypto.verify(Signer::Owner, &public, &[b"another message"], &signature), Err(CryptoError::Verify));
    }
    // A candidate that is not a scalar from 1 to n - 1 is refused: the caller draws again.
    for candidate in [[0; SCALAR], [ALL_BITS_SET; SCALAR]] {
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

/// The tests of the files of Project Wycheproof.
#[cfg(cpb_published_vectors)]
mod published {
    use super::super::p256_chacha20poly1305::diffie_hellman;
    use super::super::unit_support::{published, wycheproof};
    use super::*;

    /// Bits in a byte, for the tag sizes of Wycheproof.
    const BITS_PER_BYTE: usize = 8;

    #[test]
    fn ecdsa_p256_sha256_of_wycheproof() {
        let count = wycheproof("ECDSA P-256", &published("ecdsa_secp256r1_sha256_p1363_test.json"), |group, test| {
            let public = hex(&group["publicKey"]["uncompressed"]);
            let message = hex(&test["msg"]);
            let signature = hex(&test["sig"]);
            crypto().verify(Signer::Device, &public, &[&message], &signature).is_ok()
        });
        assert!(count > 0);
    }

    #[test]
    fn ecdh_p256_of_wycheproof() {
        let count = wycheproof("ECDH P-256", &published("ecdh_secp256r1_ecpoint_test.json"), |_, test| {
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
        let count = wycheproof("ChaCha20-Poly1305", &published("chacha20_poly1305_test.json"), |_, test| {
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
        });
        assert!(count > 0);
    }

    #[test]
    fn hkdf_sha256_of_wycheproof() {
        let count = wycheproof("HKDF-SHA256", &published("hkdf_sha256_test.json"), |_, test| {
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
        let count = wycheproof("HMAC-SHA256", &published("hmac_sha256_test.json"), |group, test| {
            let tag_bytes =
                usize::try_from(group["tagSize"].as_u64().unwrap()).unwrap().checked_div(BITS_PER_BYTE).unwrap();
            let mut tag = [0; SCALAR];
            crypto().hmac(&hex(&test["key"]), &[&hex(&test["msg"])], &mut tag).unwrap();
            let expected = hex(&test["tag"]);
            expected.len() == tag_bytes && tag[..tag_bytes] == expected[..]
        });
        assert!(count > 0);
    }
}

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The provider of suite 0x0005 against the examples of its primary sources, in
//! `crates/cpb/testdata/vectors-a79b218/sources/`: GOST R 34.11-2012 (`rfc6986.json`), Kuznyechik
//! (`rfc7801.json`), HMAC, `KDF_GOSTR3411_2012_256` and the parameter sets of the curves
//! (`rfc7836.json`), MGM (`rfc9058.json`), the signature of GOST R 34.10-2012 (`rfc7091.json`), and
//! TLSTREE, the records, the key schedule, ECDHE and a signature of the TLS 1.3 GOST suite
//! (`rfc9367.json`).

#![cfg(feature = "suite-0x0005")]

use crypto_bigint::{U256, U512, Uint};
use kuznyechik::Kuznyechik;
use kuznyechik::cipher::array::Array;
use kuznyechik::cipher::{BlockCipherEncrypt, KeyInit};
use serde_json::Value;

use super::gost_curve::{Curve, CurveValues};
use super::gost256_gost512_kuznyechikmgm::{GC256A, GC512A, signed_digest};
use super::streebog_kuznyechik::kdf_256;
use super::unit_support::{hex, hex_value, source};
use super::{CryptoError, Signer, SuiteCrypto, suite_crypto};
use crate::codec::CipherSuite;

const SUITE: CipherSuite = CipherSuite::Gost256Gost512KuznyechikMgmStreebog256;

/// Limbs of the numbers of a 256-bit and of a 512-bit curve.
const LIMBS_256: usize = U256::LIMBS;
const LIMBS_512: usize = U512::LIMBS;
/// Hexadecimal digits of a number of a 256-bit and of a 512-bit curve.
const DIGITS_256: usize = 64;
const DIGITS_512: usize = 128;
/// Bits of the output of GOST R 34.11-2012 that suite 0x0005 hashes with, and of the output that
/// owner signatures hash with.
const HASH_256_BITS: u64 = 256;
const HASH_512_BITS: u64 = 512;
/// Bytes of a GOST R 34.11-2012 output of 256 and of 512 bits.
const HASH_256_BYTES: usize = 32;
const HASH_512_BYTES: usize = 64;
/// Bytes of an MGM key, of a Kuznyechik block and of the tag.
const AEAD_KEY: usize = 32;
const TAG: usize = 16;
/// Bytes of a GC256A scalar and point, of a GC512A scalar and point.
const SCALAR_256: usize = 32;
const POINT_256: usize = 64;
const SCALAR_512: usize = 64;
const POINT_512: usize = 128;
/// `log2(h)` for the cofactor 4 of GC256A and of id-tc26-gost-3410-2012-512-paramSetC, and for
/// the cofactor 1 of the other curves (RFC 7836, Appendix A: `m / q`).
const COFACTOR_FOUR_DOUBLINGS: u32 = 2;
const COFACTOR_ONE_DOUBLINGS: u32 = 0;
/// What a server signs in TLS 1.3: 64 spaces, the context string and a zero byte before the
/// transcript hash (RFC 8446, Section 4.4.3).
const SIGNED_PADDING_BYTE: u8 = 0x20;
const SIGNED_PADDING_LENGTH: usize = 64;
const SERVER_CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify";
const CONTEXT_SEPARATOR: u8 = 0;
/// A byte with every bit set.
const ALL_BITS_SET: u8 = 0xFF;
/// The numbers of a curve: p, a, b, q and the coordinates of its base point.
const CURVE_NUMBERS: usize = 6;

/// Bytes that fill the seed of a signing key and the randomness of two signatures: any values
/// serve, and the two signatures differ only by their randomness.
const SEED_BYTE: u8 = 3;
const FIRST_RANDOMNESS_BYTE: u8 = 4;
const SECOND_RANDOMNESS_BYTE: u8 = 5;

/// id-tc26-gost-3410-2012-256-paramSetB, the curve of id-GostR3410-2001-CryptoPro-A-ParamSet
/// (RFC 9215, Section 5.2): `a`, `b`, `p`, `q`, `x` and `y` as RFC 4357, Section 11.4, prints them.
const PARAM_SET_B_256: CurveValues<'static> = CurveValues {
    p: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97",
    a: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD94",
    b: "00000000000000000000000000000000000000000000000000000000000000A6",
    q: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6C611070995AD10045841B09B761B893",
    x: "0000000000000000000000000000000000000000000000000000000000000001",
    y: "8D91E471E0989CDA27DF505A453F2B7635294F2DDF23E3B122ACC99C9E9F1E14",
    cofactor_doublings: COFACTOR_ONE_DOUBLINGS,
};

fn crypto() -> &'static dyn SuiteCrypto {
    suite_crypto(SUITE).unwrap()
}

fn cases(text: &str) -> Vec<Value> {
    source(text)["cases"].as_array().unwrap().clone()
}

fn rfc7836() -> Vec<Value> {
    cases(include_str!("../../testdata/vectors-a79b218/sources/rfc7836.json"))
}

fn rfc9367() -> Vec<Value> {
    cases(include_str!("../../testdata/vectors-a79b218/sources/rfc9367.json"))
}

fn of_kind<'c>(cases: &'c [Value], kind: &str) -> Vec<&'c Value> {
    let found: Vec<_> = cases.iter().filter(|case| case["kind"].as_str() == Some(kind)).collect();
    assert!(!found.is_empty(), "no case of kind {kind}");
    found
}

/// A hexadecimal number of a source, without leading zeros, at `digits` digits.
fn number_text(value: &Value, digits: usize) -> String {
    let text = value.as_str().unwrap().trim_start_matches('0').to_ascii_uppercase();
    assert!(text.len() <= digits, "{text} is wider than {digits} digits");
    format!("{text:0>digits$}")
}

/// The little-endian bytes of a hexadecimal number of a source.
fn little_endian(value: &Value, digits: usize) -> Vec<u8> {
    let mut bytes = hex(&number_text(value, digits));
    bytes.reverse();
    bytes
}

fn uint<const LIMBS: usize>(value: &Value, digits: usize) -> Uint<LIMBS> {
    Uint::from_be_hex(&number_text(value, digits))
}

/// The point `x | y`, each little-endian, of two numbers of a source.
fn point(x: &Value, y: &Value, digits: usize) -> Vec<u8> {
    [little_endian(x, digits), little_endian(y, digits)].concat()
}

/// A byte string of a source that the RFC prints as one number, most significant byte first.
fn reversed(value: &Value) -> Vec<u8> {
    let mut bytes = hex_value(value);
    bytes.reverse();
    bytes
}

/// The parameter set `name` of RFC 7836, Appendix A, as the curve of a test.
fn parameter_set(name: &str, digits: usize) -> [String; CURVE_NUMBERS] {
    let cases = rfc7836();
    let set = cases.iter().find(|case| case["name"].as_str() == Some(name)).unwrap();
    ["p", "a", "b", "q", "x", "y"].map(|field| number_text(&set[field], digits))
}

fn values(numbers: &[String; CURVE_NUMBERS], cofactor_doublings: u32) -> CurveValues<'_> {
    let [prime, a_coefficient, b_coefficient, order, base_x, base_y] = numbers;
    CurveValues { p: prime, a: a_coefficient, b: b_coefficient, q: order, x: base_x, y: base_y, cofactor_doublings }
}

/// GOST R 34.11-2012 of the examples of RFC 6986, Section 10: the RFC prints messages and hashes as
/// numbers, so the bytes are the reverse of what it prints. The 256-bit hash is the hash of the
/// suite; the 512-bit one is that of owner signatures.
#[test]
fn hashes_of_rfc_6986() {
    let crypto = crypto();
    for case in cases(include_str!("../../testdata/vectors-a79b218/sources/rfc6986.json")) {
        let message = reversed(&case["message"]);
        let expected = reversed(&case["digest"]);
        match case["bits"].as_u64().unwrap() {
            HASH_256_BITS => {
                let mut out = [0; HASH_256_BYTES];
                crypto.hash(&[&message], &mut out).unwrap();
                assert_eq!(out.to_vec(), expected, "{}", case["section"]);
                signed_digest(Signer::Device, &[&message], &mut out).unwrap();
                assert_eq!(out.to_vec(), expected, "{}", case["section"]);
            }
            HASH_512_BITS => {
                let mut out = [0; HASH_512_BYTES];
                signed_digest(Signer::Owner, &[&message], &mut out).unwrap();
                assert_eq!(out.to_vec(), expected, "{}", case["section"]);
            }
            other => panic!("no hash of {other} bits"),
        }
    }
}

/// The example of Kuznyechik in RFC 7801, Section 5.5.
#[test]
fn kuznyechik_of_rfc_7801() {
    for case in cases(include_str!("../../testdata/vectors-a79b218/sources/rfc7801.json")) {
        let cipher = Kuznyechik::new_from_slice(&hex_value(&case["key"])).unwrap();
        let mut block = Array::try_from(hex_value(&case["plaintext"]).as_slice()).unwrap();
        cipher.encrypt_block(&mut block);
        assert_eq!(block.to_vec(), hex_value(&case["ciphertext"]));
    }
}

/// The example of MGM with Kuznyechik in RFC 9058, Appendix A.1: sealed, and opened back.
#[test]
fn mgm_of_rfc_9058() {
    let crypto = crypto();
    for case in cases(include_str!("../../testdata/vectors-a79b218/sources/rfc9058.json")) {
        let (key, nonce, aad) =
            (hex_value(&case["key"]), hex_value(&case["nonce"]), hex_value(&case["associated_data"]));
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

/// HMAC with the 256-bit hash and `KDF_GOSTR3411_2012_256` of RFC 7836, Appendix B, examples 1
/// and 9. The 512-bit HMAC and VKO of the appendix are not used by the suite.
#[test]
fn hmac_and_kdf_of_rfc_7836() {
    let crypto = crypto();
    let cases = rfc7836();
    for case in of_kind(&cases, "hmac 256") {
        let mut out = [0; HASH_256_BYTES];
        crypto.hmac(&hex_value(&case["key"]), &[&hex_value(&case["data"])], &mut out).unwrap();
        assert_eq!(out.to_vec(), hex_value(&case["mac"]));
    }
    for case in of_kind(&cases, "kdf") {
        let mut out = [0; HASH_256_BYTES];
        kdf_256(&hex_value(&case["key"]), &hex_value(&case["label"]), &hex_value(&case["seed"]), &mut out).unwrap();
        assert_eq!(out.to_vec(), hex_value(&case["value"]));
    }
}

/// The curves of the suite are those of RFC 7836, Appendix A, number for number, and each base
/// point is on its curve.
#[test]
fn curves_are_those_of_rfc_7836() {
    for (code, name, digits) in [
        (&GC256A, "id-tc26-gost-3410-2012-256-paramSetA", DIGITS_256),
        (&GC512A, "id-tc26-gost-3410-12-512-paramSetA", DIGITS_512),
    ] {
        let source = parameter_set(name, digits);
        assert_eq!([code.p, code.a, code.b, code.q, code.x, code.y].map(str::to_string), source, "{name}");
    }
    let cases = rfc7836();
    for (name, doublings) in [
        ("id-tc26-gost-3410-2012-256-paramSetA", COFACTOR_FOUR_DOUBLINGS),
        ("id-tc26-gost-3410-12-512-paramSetA", COFACTOR_ONE_DOUBLINGS),
    ] {
        let set = cases.iter().find(|case| case["name"].as_str() == Some(name)).unwrap();
        let cofactor =
            uint::<LIMBS_512>(&set["m"], DIGITS_512).checked_div(&uint::<LIMBS_512>(&set["q"], DIGITS_512)).unwrap();
        assert_eq!(cofactor, Uint::ONE.shl(doublings), "{name}");
    }
    let device = Curve::<LIMBS_256>::new(&GC256A);
    let owner = Curve::<LIMBS_512>::new(&GC512A);
    let mut out = [0; POINT_256];
    device.public_key(&Uint::ONE, &mut out).unwrap();
    device.decode(&out).unwrap();
    let mut out = [0; POINT_512];
    owner.public_key(&Uint::ONE, &mut out).unwrap();
    owner.decode(&out).unwrap();
}

/// The example of RFC 7091, Section 7: the public key of `d`, the signature with the given `e`
/// and `k`, and its verification.
#[test]
fn signature_of_rfc_7091() {
    for case in cases(include_str!("../../testdata/vectors-a79b218/sources/rfc7091.json")) {
        let numbers = ["p", "a", "b", "q", "x_p", "y_p"].map(|field| number_text(&case[field], DIGITS_256));
        assert_eq!(case["m"], case["q"], "a curve of cofactor 1");
        let curve = Curve::<LIMBS_256>::new(&values(&numbers, COFACTOR_ONE_DOUBLINGS));
        let private = uint::<LIMBS_256>(&case["d"], DIGITS_256);
        let public = point(&case["x_q"], &case["y_q"], DIGITS_256);
        let mut out = [0; POINT_256];
        curve.public_key(&private, &mut out).unwrap();
        assert_eq!(out.to_vec(), public);
        let digest = uint::<LIMBS_256>(&case["e"], DIGITS_256);
        let mut signature = [0; POINT_256];
        curve.sign_with_k(&private, &digest, &uint(&case["k"], DIGITS_256), &mut signature).unwrap();
        let expected = point(&case["r"], &case["s"], DIGITS_256);
        assert_eq!(signature.to_vec(), expected);
        let key = curve.verifying_key(&public).unwrap();
        assert_eq!(curve.verify_digest(&key, &digest, &signature), Ok(()));
        let other = digest.wrapping_add(&Uint::ONE);
        assert_eq!(curve.verify_digest(&key, &other, &signature), Err(CryptoError::Verify));
    }
}

/// TLSTREE of RFC 9367, Appendix A.1.2: the key of every record index printed there.
#[test]
fn tlstree_of_rfc_9367() {
    let crypto = crypto();
    let cases = rfc9367();
    for case in of_kind(&cases, "tlstree") {
        let mut key = [0; AEAD_KEY];
        crypto.record_key(&hex_value(&case["root_key"]), case["index"].as_u64().unwrap(), &mut key).unwrap();
        assert_eq!(key.to_vec(), hex_value(&case["key"]), "{} {}", case["root"], case["index"]);
    }
}

/// The records of RFC 9367, Appendix A.1.2, sealed with their key and nonce: the header of each
/// record is its associated data and comes before the sealed bytes.
#[test]
fn records_of_rfc_9367() {
    let crypto = crypto();
    let cases = rfc9367();
    for case in of_kind(&cases, "record") {
        let (key, nonce, aad) =
            (hex_value(&case["key"]), hex_value(&case["nonce"]), hex_value(&case["associated_data"]));
        let plaintext = hex_value(&case["plaintext"]);
        let record = hex_value(&case["ciphertext"]);
        let (header, sealed) = record.split_at(aad.len());
        assert_eq!(header, aad.as_slice());
        let mut buffer = [plaintext.clone(), vec![0; TAG]].concat();
        crypto.aead_seal(&key, &nonce, &aad, &mut buffer).unwrap();
        assert_eq!(buffer.as_slice(), sealed);
        crypto.aead_open(&key, &nonce, &aad, &mut buffer).unwrap();
        assert_eq!(buffer[..plaintext.len()], plaintext);
    }
}

/// `HKDF-Expand-Label` of TLS 1.3 (RFC 8446, Section 7.1) with the HKDF of the suite.
fn expand_label(secret: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) {
    const TLS_LABEL_PREFIX: &[u8] = b"tls13 ";
    let length = u16::try_from(out.len()).unwrap().to_be_bytes();
    let label_length = [u8::try_from(TLS_LABEL_PREFIX.len().checked_add(label.len()).unwrap()).unwrap()];
    let context_length = [u8::try_from(context.len()).unwrap()];
    crypto()
        .hkdf_expand(secret, &[&length, &label_length, TLS_LABEL_PREFIX, label, &context_length, context], out)
        .unwrap();
}

/// The key schedule of RFC 9367, Appendix A.1.2, from the early secret to the server handshake
/// keys and its Finished value: HKDF, HMAC and the hash of the suite together.
#[test]
fn key_schedule_of_rfc_9367() {
    let crypto = crypto();
    let cases = rfc9367();
    for case in of_kind(&cases, "key schedule") {
        let value = |field: &str| hex_value(&case[field]);
        let zeros = [0; HASH_256_BYTES];
        let mut out = [0; HASH_256_BYTES];
        crypto.hkdf_extract(&zeros, &[&zeros], &mut out).unwrap();
        assert_eq!(out.to_vec(), value("early_secret"));
        let mut empty_hash = [0; HASH_256_BYTES];
        crypto.hash(&[], &mut empty_hash).unwrap();
        expand_label(&value("early_secret"), b"derived", &empty_hash, &mut out);
        assert_eq!(out.to_vec(), value("derived"));
        crypto.hkdf_extract(&value("derived"), &[&value("shared")], &mut out).unwrap();
        assert_eq!(out.to_vec(), value("handshake_secret"));
        expand_label(&value("handshake_secret"), b"s hs traffic", &value("transcript_hash"), &mut out);
        assert_eq!(out.to_vec(), value("traffic_secret"));
        expand_label(&value("traffic_secret"), b"key", &[], &mut out);
        assert_eq!(out.to_vec(), value("key"));
        let mut iv = [0; TAG];
        expand_label(&value("traffic_secret"), b"iv", &[], &mut iv);
        assert_eq!(iv.to_vec(), value("iv"));
        expand_label(&value("traffic_secret"), b"finished", &[], &mut out);
        assert_eq!(out.to_vec(), value("finished_key"));
        crypto.hmac(&value("finished_key"), &[&value("finished_transcript_hash")], &mut out).unwrap();
        assert_eq!(out.to_vec(), value("finished"));
    }
}

/// ECDHE of RFC 9367, Appendix A.1.2, on id-tc26-gost-3410-2012-512-paramSetC, a curve of cofactor
/// 4 like GC256A: the public key of each private key, and the x coordinate of `(h · d) · Q`.
#[test]
fn ecdhe_of_rfc_9367() {
    let numbers = parameter_set("id-tc26-gost-3410-2012-512-paramSetC", DIGITS_512);
    let curve = Curve::<LIMBS_512>::new(&values(&numbers, COFACTOR_FOUR_DOUBLINGS));
    let cases = rfc9367();
    for case in of_kind(&cases, "ecdhe") {
        assert_eq!(case["curve"].as_str(), Some("id-tc26-gost-3410-2012-512-paramSetC"));
        let private = curve.private_scalar(&hex_value(&case["private_key"])).unwrap();
        let mut public = [0; POINT_512];
        curve.public_key(&private, &mut public).unwrap();
        assert_eq!(public.to_vec(), hex_value(&case["public_key"]));
        let mut shared = [0; SCALAR_512];
        curve.shared_x(&private, &hex_value(&case["peer_public_key"]), &mut shared).unwrap();
        assert_eq!(shared.to_vec(), hex_value(&case["shared"]));
    }
}

/// The `CertificateVerify` signature of RFC 9367, Appendix A.1.2, on
/// id-tc26-gost-3410-2012-256-paramSetB: it verifies over what a TLS 1.3 server signs, which
/// settles how a hash is read as the number `e` (little-endian), and fails over anything else.
#[test]
fn certificate_verify_of_rfc_9367() {
    let curve = Curve::<LIMBS_256>::new(&PARAM_SET_B_256);
    let cases = rfc9367();
    for case in of_kind(&cases, "certificate verify") {
        assert_eq!(case["curve"].as_str(), Some("id-tc26-gost-3410-2012-256-paramSetB"));
        let key = curve.verifying_key(&hex_value(&case["public_key"])).unwrap();
        let signed = [
            vec![SIGNED_PADDING_BYTE; SIGNED_PADDING_LENGTH],
            SERVER_CONTEXT.to_vec(),
            vec![CONTEXT_SEPARATOR],
            hex_value(&case["transcript_hash"]),
        ]
        .concat();
        let signature = hex_value(&case["signature"]);
        let mut digest = [0; HASH_256_BYTES];
        signed_digest(Signer::Device, &[&signed], &mut digest).unwrap();
        assert_eq!(curve.verify_digest(&key, &curve.digest_scalar(&digest).unwrap(), &signature), Ok(()));
        digest.reverse();
        assert_eq!(
            curve.verify_digest(&key, &curve.digest_scalar(&digest).unwrap(), &signature),
            Err(CryptoError::Verify),
            "the hash read big-endian does not verify",
        );
    }
}

/// Both signatures of the suite: a key pair from a candidate, two signatures with random k that differ
/// and verify, and refusals of a wrong message, of a key off the curve and of a scalar out of
/// range.
#[test]
fn both_signers_sign_and_verify() {
    let crypto = crypto();
    let lengths = crypto.private_lengths();
    let message: &[&[u8]] = &[b"signature ", b"content"];
    for (signer, point_length) in [(Signer::Device, POINT_256), (Signer::Owner, POINT_512)] {
        let sizes = lengths.signature(signer);
        assert_eq!(sizes.randomness, point_length, "twice the bytes of a scalar");
        let (mut private, mut public) = (vec![0; sizes.private_key], vec![0; point_length]);
        crypto.signature_key_pair(signer, &vec![SEED_BYTE; sizes.candidate], &mut private, &mut public).unwrap();
        let (mut first, mut second) = (vec![0; point_length], vec![0; point_length]);
        crypto.sign(signer, &private, message, &vec![FIRST_RANDOMNESS_BYTE; sizes.randomness], &mut first).unwrap();
        crypto.sign(signer, &private, message, &vec![SECOND_RANDOMNESS_BYTE; sizes.randomness], &mut second).unwrap();
        assert_ne!(first, second);
        assert_eq!(crypto.verify(signer, &public, message, &first), Ok(()));
        assert_eq!(crypto.verify(signer, &public, &[b"signature content"], &second), Ok(()), "parts are concatenated");
        assert_eq!(crypto.verify(signer, &public, &[b"another"], &second), Err(CryptoError::Verify));
        let mut off_curve = public.clone();
        if let Some(byte) = off_curve.first_mut() {
            *byte ^= 1;
        }
        assert_eq!(crypto.verify(signer, &off_curve, message, &first), Err(CryptoError::Encoding));
        let beyond = vec![ALL_BITS_SET; point_length];
        assert_eq!(crypto.verify(signer, &beyond, message, &first), Err(CryptoError::Encoding));
        let zero = vec![0; sizes.candidate];
        let result = crypto.signature_key_pair(signer, &zero, &mut private, &mut public);
        assert_eq!(result, Err(CryptoError::NotAKey));
        assert_eq!(
            crypto.sign(signer, &zero, message, &vec![FIRST_RANDOMNESS_BYTE; sizes.randomness], &mut first),
            Err(CryptoError::Encoding)
        );
        assert_eq!(crypto.verify(signer, &public, message, &vec![0; point_length]), Err(CryptoError::Verify));
    }
}

/// `DeriveKeyPair` gives a scalar below `q`, with the top bit of its last byte cleared, and the
/// public key of that scalar; `Encap` and `Decap` agree; a key off the curve is refused.
#[test]
fn key_encapsulation_round_trip() {
    const KEM_SEED_BYTE: u8 = 7;
    const RANDOMNESS_BYTE: u8 = 9;
    const TOP_BIT: u8 = 0x80;
    let crypto = crypto();
    let lengths = crypto.private_lengths();
    let (mut private, mut public) = ([0; SCALAR_256], [0; POINT_256]);
    crypto.kem_derive_key_pair(&vec![KEM_SEED_BYTE; lengths.kem_seed], &mut private, &mut public).unwrap();
    assert_eq!(private.last().map(|byte| byte & TOP_BIT), Some(0));
    let curve = Curve::<LIMBS_256>::new(&GC256A);
    let mut expected = [0; POINT_256];
    curve.public_key(&curve.private_scalar(&private).unwrap(), &mut expected).unwrap();
    assert_eq!(public, expected);
    let (mut sent, mut received, mut enc) = ([0; HASH_256_BYTES], [0; HASH_256_BYTES], [0; POINT_256]);
    let randomness = vec![RANDOMNESS_BYTE; lengths.kem_encapsulation_randomness];
    crypto.kem_encap(&public, &randomness, &mut sent, &mut enc).unwrap();
    crypto.kem_decap(&enc, &private, &public, &mut received).unwrap();
    assert_eq!(sent, received);
    let mut off_curve = public;
    off_curve[0] ^= 1;
    assert_eq!(crypto.kem_encap(&off_curve, &randomness, &mut sent, &mut enc), Err(CryptoError::Encoding));
    let mut off_curve_enc = enc;
    off_curve_enc[0] ^= 1;
    assert_eq!(crypto.kem_decap(&off_curve_enc, &private, &public, &mut received), Err(CryptoError::Decap));
}

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `spake2plus`: the examples of RFC 9383, Appendix C, and the edges of the
//! arithmetic.

use serde_json::Value;

use super::super::unit_support::{cases, hex, hex_value};
use super::*;

/// The example of RFC 9383, Appendix C, for the ciphersuite `name`.
fn example(name: &str) -> Value {
    let cases = cases(include_str!("../../../testdata/vectors-c227b25/sources/rfc9383.json"));
    cases.into_iter().find(|case| case["ciphersuite"] == name).unwrap()
}

/// A scalar of an example as the random bytes that are reduced to it.
fn widened(scalar: &Value) -> Vec<u8> {
    [vec![0; EXTRA_BYTES], hex_value(scalar)].concat()
}

/// Runs an example on both sides: `w0`, `w1`, `x`, `y`, the identities and `Context` are given, the
/// shares, the tags and the shared key are checked. `Z`, `V`, `TT` and `K_main` are in each of them.
fn check_example<S: Spake2PlusSuite>(spake: &Spake2Plus<S>, name: &str) {
    let example = example(name);
    let bytes = |field: &str| hex_value(&example[field]);
    let code_keys = [bytes("w0"), bytes("w1")].concat();
    let registration = [bytes("w0"), bytes("L")].concat();
    let (x, y) = (widened(&example["x"]), widened(&example["y"]));
    let (context, host, new_device) = (bytes("context"), bytes("id_prover"), bytes("id_verifier"));
    let mut share_p = vec![0; S::POINT];
    spake.host_share(&code_keys, &x, &mut share_p).unwrap();
    assert_eq!(share_p, bytes("share_p"));
    let transcript =
        ShortCodeTranscript { context: &context, host: &host, new_device: &new_device, salt: &[], share_p: &share_p };
    let mut share_v = vec![0; S::POINT];
    let verifier = spake.new_device_keys(&registration, &y, &transcript, &mut share_v).unwrap();
    assert_eq!(share_v, bytes("share_v"));
    let prover = spake.host_keys(&code_keys, &x, &transcript, &share_v).unwrap();
    for keys in [&verifier, &prover] {
        assert_eq!(keys.host_tag(), bytes("confirm_p"));
        assert_eq!(keys.new_device_tag(), bytes("confirm_v"));
        assert_eq!(keys.unchecked_shared_key(), bytes("K_shared"));
        assert_eq!(keys.check_host_tag(&bytes("confirm_p")).unwrap(), bytes("K_shared"));
        assert_eq!(keys.check_new_device_tag(&bytes("confirm_v")).unwrap(), bytes("K_shared"));
    }
}

/// The big-endian bytes that `bytes` reduce to.
fn reduced<S: Spake2PlusSuite>(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0; S::SCALAR];
    Spake2Plus::<S>::write_scalar(&Spake2Plus::<S>::reduce(bytes).unwrap(), &mut out).unwrap();
    out
}

/// The edges of the reduction: the largest input, and the largest multiple of the order below it
/// with its two neighbours. `of_largest` and `multiple` are computed with plain integers.
fn check_reduction<S: Spake2PlusSuite>(of_largest: &str, multiple: &str) {
    let wide = Spake2Plus::<S>::WIDE;
    assert_eq!(reduced::<S>(&vec![u8::MAX; wide]), hex(of_largest));
    let mut around = hex(multiple);
    let zero = vec![0; S::SCALAR];
    assert_eq!(reduced::<S>(&around), zero);
    let last = around.last_mut().unwrap();
    *last = last.checked_add(1).unwrap();
    let mut one = zero;
    *one.last_mut().unwrap() = 1;
    assert_eq!(reduced::<S>(&around), one);
    let long = vec![0; wide.checked_add(1).unwrap()];
    for wrong in [&long, &long[2..], &[]] {
        assert_eq!(Spake2Plus::<S>::reduce(wrong).err(), Some(CryptoError::Length));
    }
}

/// `M` and `N` against the compressed form that RFC 9383, Section 4, prints: the same x, and y with
/// the parity of the first byte.
fn check_points<S: Spake2PlusSuite>(m: &str, n: &str) {
    const EVEN_Y: u8 = 0x02;
    const LOWEST_BIT: u8 = 1;
    for (uncompressed, compressed) in [(S::M, m), (S::N, n)] {
        Spake2Plus::<S>::read_point(uncompressed).unwrap();
        let compressed = hex(compressed);
        assert_eq!(uncompressed[1..=S::SCALAR], compressed[1..]);
        assert_eq!(EVEN_Y | (uncompressed.last().unwrap() & LOWEST_BIT), compressed[0]);
    }
}

/// Every length but the right one is refused, each slice in turn, and so is every form of a point
/// but the uncompressed one.
fn check_refusals<S: Spake2PlusSuite>(spake: &Spake2Plus<S>) {
    const COMPRESSED: u8 = 0x02;
    let lengths = spake.lengths();
    let generator = {
        let mut out = vec![0; S::POINT];
        Spake2Plus::<S>::write_point(&Point::<S>::generator(), CryptoError::NotAKey, &mut out).unwrap();
        out
    };
    let mut one = vec![0; lengths.share_secret];
    *one.last_mut().unwrap() = 1;
    let code_keys = vec![1; lengths.code_keys];
    let registration = [vec![1; S::SCALAR], generator.clone()].concat();
    let transcript =
        ShortCodeTranscript { context: b"context", host: b"host", new_device: b"new", salt: &[], share_p: &generator };
    let mut share = vec![0; S::POINT];
    let short_share = ShortCodeTranscript { share_p: &generator[1..], ..transcript };
    let mut compressed = generator.clone();
    compressed[0] = COMPRESSED;
    let other_form = ShortCodeTranscript { share_p: &compressed, ..transcript };
    let length = Some(CryptoError::Length);
    assert_eq!(spake.host_share(&code_keys[1..], &one, &mut share).err(), length);
    assert_eq!(spake.host_share(&code_keys, &one[1..], &mut share).err(), length);
    assert_eq!(spake.host_share(&code_keys, &one, &mut share[1..]).err(), length);
    assert_eq!(spake.new_device_keys(&registration[1..], &one, &transcript, &mut share).err(), length);
    assert_eq!(spake.new_device_keys(&registration, &one[1..], &transcript, &mut share).err(), length);
    assert_eq!(spake.new_device_keys(&registration, &one, &transcript, &mut share[1..]).err(), length);
    assert_eq!(spake.new_device_keys(&registration, &one, &short_share, &mut share).err(), length);
    let encoding = Some(CryptoError::Encoding);
    assert_eq!(spake.new_device_keys(&registration, &one, &other_form, &mut share).err(), encoding);
    assert_eq!(spake.host_keys(&code_keys[1..], &one, &transcript, &generator).err(), length);
    assert_eq!(spake.host_keys(&code_keys, &one[1..], &transcript, &generator).err(), length);
    assert_eq!(spake.host_keys(&code_keys, &one, &transcript, &generator[1..]).err(), length);
    assert_eq!(spake.host_keys(&code_keys, &one, &transcript, &compressed).err(), encoding);
    // `0*P + 0*M` is the point at infinity, which no share is.
    let (no_keys, zero) = (vec![0; lengths.code_keys], vec![0; lengths.share_secret]);
    assert_eq!(spake.host_share(&no_keys, &zero, &mut share).err(), Some(CryptoError::NotAKey));
    let code = b"20202021";
    let (mut keys, mut made) = (vec![0; lengths.code_keys], vec![0; lengths.registration]);
    assert_eq!(spake.code_keys(&code[1..], b"salt", NonZeroU32::MIN, &mut keys).err(), length);
    assert_eq!(spake.code_keys(code, b"salt", NonZeroU32::MIN, &mut keys[1..]).err(), length);
    assert_eq!(spake.register(&code[1..], b"salt", NonZeroU32::MIN, &mut made).err(), length);
    assert_eq!(spake.register(code, b"salt", NonZeroU32::MIN, &mut made[1..]).err(), length);
}

#[cfg(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003"))]
mod p256_sha256 {
    use super::*;

    #[test]
    fn gives_the_values_of_rfc_9383() {
        check_example(&SPAKE2_PLUS_P256, "SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256");
    }

    #[test]
    fn reduces_at_the_edges() {
        check_reduction::<P256Sha256>(
            "fffffffe00000001431905529c0166cd22159165b6faae70f756a571fc632550",
            "ffffffffffffffff00000001fffffffebce6faad63fe9932ddea6e9a4905518f\
             08a95a8e039cdaaf",
        );
    }

    #[test]
    fn has_the_points_of_rfc_9383() {
        check_points::<P256Sha256>(
            "02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f",
            "03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49",
        );
    }

    #[test]
    fn refuses_wrong_lengths_and_forms() {
        check_refusals(&SPAKE2_PLUS_P256);
    }
}

#[cfg(feature = "suite-0x0004")]
mod p384_sha512 {
    use super::*;

    #[test]
    fn gives_the_values_of_rfc_9383() {
        check_example(&SPAKE2_PLUS_P384, "SPAKE2+-P384-SHA512-HKDF-SHA512-HMAC-SHA512");
    }

    #[test]
    fn reduces_at_the_edges() {
        check_reduction::<P384Sha512>(
            "00000000000000000000000000000000389cb27e0bc8d220a7e5f24db74f5885\
             1313e695333ad68cffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
             581a0db248b0a77aecec196accc529730000000000000000",
        );
    }

    #[test]
    fn has_the_points_of_rfc_9383() {
        check_points::<P384Sha512>(
            "030ff0895ae5ebf6187080a82d82b42e2765e3b2f8749c7e05eba366434b363d\
             3dc36f15314739074d2eb8613fceec2853",
            "02c72cf2e390853a1c1c4ad816a62fd15824f56078918f43f922ca21518f9c54\
             3bb252c5490214cf9aa3f0baab4b665c10",
        );
    }

    #[test]
    fn refuses_wrong_lengths_and_forms() {
        check_refusals(&SPAKE2_PLUS_P384);
    }
}

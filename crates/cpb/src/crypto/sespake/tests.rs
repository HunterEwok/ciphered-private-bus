// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `sespake`: the example of RFC 8133, Appendix A.2.6, and shares with a
//! part of small order.

use crypto_bigint::U256;
use serde_json::Value;

use super::super::unit_support::{cases, hex, hex_value};
use super::*;

/// Hexadecimal digits of a number of the curve.
const NUMBER_DIGITS: usize = 64;
/// The number of iterations of F (RFC 8133, Section 4.1).
const ITERATIONS: NonZeroU32 = NonZeroU32::new(2000).unwrap();
/// The points of order 2 and 4 of GC256A, as BYTES of a point.
const ORDER_TWO: &str = "aa4aa1e7dc7530a67ec42a195cfe448758d978d4444b978e15ff95f573fe0001\
                         0000000000000000000000000000000000000000000000000000000000000000";
const ORDER_FOUR: &str = "77592f8c11c5e7acc09d6af3d1805dbc5393c3955d5ab43875003505c6807f7f\
                          cd0e8ea4344fb70642d93fda75821835fbb94ac1180f1daa5f019f0f52827e7e";

/// The example of RFC 8133, Appendix A.2.6.
fn example() -> Value {
    let [case] =
        <[Value; 1]>::try_from(cases(include_str!("../../../testdata/vectors-e9e98b2/sources/rfc8133.json"))).unwrap();
    case
}

/// A number the RFC prints, little-endian.
fn number(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    assert!(text.len() <= NUMBER_DIGITS);
    let mut bytes = hex(&format!("{text:0>NUMBER_DIGITS$}"));
    bytes.reverse();
    bytes
}

/// BYTES of a point the RFC prints.
fn point(value: &Value) -> Vec<u8> {
    [number(&value["x"]), number(&value["y"])].concat()
}

fn share_secret(value: &Value) -> Vec<u8> {
    [number(value), vec![0; SCALAR]].concat()
}

/// The transcript of the example has no `ID_ALG`, so it is empty here.
fn transcript<'t>(salt: &'t [u8], identities: [&'t [u8]; 2], share_p: &'t [u8]) -> ShortCodeTranscript<'t> {
    let [host, new_device] = identities;
    ShortCodeTranscript { context: &[], host, new_device, salt, share_p }
}

#[test]
fn gives_the_values_of_rfc_8133() {
    let example = example();
    let salt = hex_value(&example["salt"]);
    assert_eq!(point(&example["q_ind"]), Q_1);
    let stretched = stretch(&hex_value(&example["password"]), &salt, ITERATIONS).unwrap();
    assert_eq!(stretched.as_slice(), hex_value(&example["f"]));
    let mut q_pw = [0; POINT];
    write_q_pw(&stretched, &mut q_pw).unwrap();
    assert_eq!(q_pw.as_slice(), point(&example["q_pw"]));
    let (alpha, beta) = (share_secret(&example["alpha"]), share_secret(&example["beta"]));
    let mut u_1 = [0; POINT];
    SESPAKE.host_share(&q_pw, &alpha, &mut u_1).unwrap();
    assert_eq!(u_1.as_slice(), point(&example["u_1"]));
    let (id_a, id_b) = (hex_value(&example["id_a"]), hex_value(&example["id_b"]));
    let transcript = transcript(&salt, [&id_a, &id_b], &u_1);
    let mut u_2 = [0; POINT];
    let new_device = SESPAKE.new_device_keys(&q_pw, &beta, &transcript, &mut u_2).unwrap();
    assert_eq!(u_2.as_slice(), point(&example["u_2"]));
    let host = SESPAKE.host_keys(&q_pw, &alpha, &transcript, &u_2).unwrap();
    for (keys, key) in [(&new_device, "k_b"), (&host, "k_a")] {
        assert_eq!(keys.unchecked_shared_key(), hex_value(&example[key]));
        assert_eq!(keys.host_tag(), hex_value(&example["mac_a"]));
        assert_eq!(keys.new_device_tag(), hex_value(&example["mac_b"]));
        assert!(!keys.quits);
    }
}

/// `Q_1` is of order `q`, as RFC 8133, Section 4.1, asks.
#[test]
fn the_point_of_the_code_is_in_the_subgroup() {
    DEVICE_CURVE.verifying_key(&Q_1).unwrap();
}

/// `left + right`, both BYTES of a point.
fn sum(left: &[u8], right: &[u8]) -> Vec<u8> {
    let mut out = vec![0; POINT];
    let points = [left, right].map(|bytes| DEVICE_CURVE.decode(bytes).unwrap());
    let [left, right] = &points;
    Gc256a::encode(&DEVICE_CURVE.add(left, right), &mut out).unwrap();
    out
}

fn small_number(value: u8) -> Vec<u8> {
    [vec![value], vec![0; SHARE_SECRET - 1]].concat()
}

/// `Q_PW` of the tests below, and `u_1` of an honest host for it.
fn honest_values() -> ([u8; POINT], [u8; POINT]) {
    const ALPHA: u8 = 5;
    let (mut q_pw, mut u_1) = ([0; POINT], [0; POINT]);
    SESPAKE.register(b"20202021202", &[1; SALT], NonZeroU32::MIN, &mut q_pw).unwrap();
    SESPAKE.host_share(&q_pw, &small_number(ALPHA), &mut u_1).unwrap();
    (q_pw, u_1)
}

/// The keys of a new device with the random bytes `beta` for a share of the host.
fn keys_for(q_pw: &[u8], beta: &[u8], share: &[u8]) -> ShortCodeKeys {
    let mut u_2 = [0; POINT];
    SESPAKE.new_device_keys(q_pw, beta, &transcript(&[1; SALT], [b"A", b"B"], share), &mut u_2).unwrap()
}

/// A share that leaves a point of small order, or the point at infinity, without `Q_PW` makes the
/// new device quit whatever tag it is shown (RFC 8133, Section 4.3, Steps 12 and 24), and so does
/// the one share for which the addition of `Q_PW` has no result.
#[test]
fn a_share_that_leaves_a_point_of_small_order_is_never_confirmed() {
    const BETA: u8 = 7;
    let (q_pw, u_1) = honest_values();
    let beta = small_number(BETA);
    let mut opposite = vec![0; POINT];
    Gc256a::encode(&Gc256a::negate(&DEVICE_CURVE.decode(&q_pw).unwrap()), &mut opposite).unwrap();
    let shares = [
        opposite.clone(),
        sum(&opposite, &hex(ORDER_TWO)),
        sum(&opposite, &hex(ORDER_FOUR)),
        sum(&q_pw, &hex(ORDER_TWO)),
    ];
    for share in shares {
        let keys = keys_for(&q_pw, &beta, &share);
        assert!(keys.quits);
        assert_eq!(keys.check_host_tag(keys.host_tag()), Err(CryptoError::Verify));
    }
    for share in [u_1.as_slice(), &q_pw] {
        let keys = keys_for(&q_pw, &beta, share);
        keys.check_host_tag(keys.host_tag()).unwrap();
    }
}

/// The multiple of Step 13 is `m/q * beta` modulo `q`, as RFC 8133, Section 4.3, writes it: a part
/// of small order of the share stays in the key when that product is not below `q`, and falls out of
/// it when it is.
#[test]
fn the_multiple_of_the_key_is_reduced_by_the_order_of_the_subgroup() {
    const BELOW: u8 = 7;
    let (q_pw, u_1) = honest_values();
    let mut wrapping = order_bytes();
    wrapping[0] -= 1;
    wrapping.extend([0; SCALAR]);
    for small in [ORDER_TWO, ORDER_FOUR] {
        let share = sum(&u_1, &hex(small));
        for (beta, falls_out) in [(&small_number(BELOW), true), (&wrapping, false)] {
            let (honest, other) = (keys_for(&q_pw, beta, &u_1), keys_for(&q_pw, beta, &share));
            assert_eq!(honest.unchecked_shared_key() == other.unchecked_shared_key(), falls_out);
        }
    }
}

/// `q`, little-endian.
fn order_bytes() -> Vec<u8> {
    U256::from_be_hex(super::super::gost256_gost512_kuznyechikmgm::GC256A.q).to_le_bytes().to_vec()
}

#[test]
fn a_share_secret_is_reduced_over_both_halves() {
    let mut order = order_bytes();
    order.extend([0; SCALAR]);
    assert_eq!(share_scalar(&order).err(), Some(CryptoError::NotAKey), "zero is not in the range");
    order[0] += 1;
    assert_eq!(*share_scalar(&order).unwrap(), U256::ONE);
    // The largest value, computed with plain integers.
    assert_eq!(
        *share_scalar(&[u8::MAX; SHARE_SECRET]).unwrap(),
        U256::from_be_hex("0FB1FBC48B0F0EB4D0593365F9384BCD7556091C4805CAA457CB446240DD170F")
    );
}

/// Every length but the right one is refused, each slice in turn.
#[test]
fn refuses_wrong_lengths() {
    let length = Some(CryptoError::Length);
    let (code, salt) = (b"20202021202", [1; SALT]);
    let mut q_pw = [0; POINT];
    assert_eq!(SESPAKE.register(&code[1..], &salt, NonZeroU32::MIN, &mut q_pw).err(), length);
    assert_eq!(SESPAKE.register(code, &salt[1..], NonZeroU32::MIN, &mut q_pw).err(), length);
    assert_eq!(SESPAKE.code_keys(code, &salt, NonZeroU32::MIN, &mut q_pw[1..]).err(), length);
    let one = small_number(1);
    let (mut base, mut share) = ([0; POINT], [0; POINT]);
    Gc256a::encode(DEVICE_CURVE.base(), &mut base).unwrap();
    assert_eq!(SESPAKE.host_share(&base[1..], &one, &mut share).err(), length);
    assert_eq!(SESPAKE.host_share(&base, &one[1..], &mut share).err(), length);
    // `P - P` is the point at infinity, which no share is.
    assert_eq!(SESPAKE.host_share(&base, &one, &mut share).err(), Some(CryptoError::NotAKey));
    let honest = transcript(&salt, [b"A", b"B"], &base);
    let short_salt = transcript(&salt[1..], [b"A", b"B"], &base);
    let short_share = transcript(&salt, [b"A", b"B"], &base[1..]);
    assert_eq!(SESPAKE.new_device_keys(&base[1..], &one, &honest, &mut share).err(), length);
    assert_eq!(SESPAKE.new_device_keys(&base, &one[1..], &honest, &mut share).err(), length);
    assert_eq!(SESPAKE.new_device_keys(&base, &one, &honest, &mut share[1..]).err(), length);
    assert_eq!(SESPAKE.new_device_keys(&base, &one, &short_salt, &mut share).err(), length);
    assert_eq!(SESPAKE.new_device_keys(&base, &one, &short_share, &mut share).err(), length);
    assert_eq!(SESPAKE.host_keys(&base[1..], &one, &honest, &base).err(), length);
    assert_eq!(SESPAKE.host_keys(&base, &one[1..], &honest, &base).err(), length);
    assert_eq!(SESPAKE.host_keys(&base, &one, &short_salt, &base).err(), length);
    assert_eq!(SESPAKE.host_keys(&base, &one, &honest, &base[1..]).err(), length);
}

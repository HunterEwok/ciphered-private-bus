// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Unit tests of the module `gost_curve`.

//! Edge values of the arithmetic on GC256A, each against a value computed separately with the
//! affine group law (RFC 7091, Section 5) in plain integers, written here as little-endian
//! hexadecimal.

use crypto_bigint::{U256, Uint};

use super::super::gost256_gost512_kuznyechikmgm::GC256A;
use super::super::unit_support::hex;
use super::super::{CryptoError, Signer, suite_crypto};
use super::{Curve, Point};
use crate::codec::CipherSuite;

const LIMBS: usize = U256::LIMBS;
/// The scalar of `2 P`.
const TWO: u8 = 2;
type Gc256a = Curve<LIMBS>;

/// `x | y` of the base point `P`, of `2 P`, and the y coordinate of `-P = (q - 1) P`.
const BASE: &str = "28aa2d74fe82258bc7022e9396918b65bbb21257422309880d2ce8a54384e391\
                    5c2e3232db8a26af40677644530bde5f56e946bbc486578975031aab23948732";
const TWICE_BASE: &str = "4c17ec521463747774e8f38be3863eb5193e9c0ddab70d22ca16d6580e74c6e8\
                          81933034c44b26f3d42ecc7f94bcf4ae8bbeb4295f577b32a2290a565e7a830b";
const NEGATED_BASE_Y: &str = "3bcfcdcd2475d950bf9889bbacf421a0a916b9443b79a8768afce554dc6b78cd";
/// The three points of small order of GC256A: the one of order 2 and the two of order 4.
const ORDER_TWO: &str = "aa4aa1e7dc7530a67ec42a195cfe448758d978d4444b978e15ff95f573fe0001\
                         0000000000000000000000000000000000000000000000000000000000000000";
const ORDER_FOUR: &str = "77592f8c11c5e7acc09d6af3d1805dbc5393c3955d5ab43875003505c6807f7f\
                          cd0e8ea4344fb70642d93fda75821835fbb94ac1180f1daa5f019f0f52827e7e";
const ORDER_FOUR_NEGATED: &str = "77592f8c11c5e7acc09d6af3d1805dbc5393c3955d5ab43875003505c6807f7f\
                                  caee715bcbb048f9bd26c0258a7de7ca0446b53ee7f0e255a0fe60f0ad7d8181";
/// `p`; the point of the curve with the smallest x, 6, and that x written as `6 + p`.
const FIELD_PRIME: &str = "97fdffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const SMALL_X_POINT: &str = "0600000000000000000000000000000000000000000000000000000000000000\
                             62510d2db962d2e85b02375ebb59388860869bbb1a74706e89c5620cc03242c5";
const SMALL_X_PLUS_PRIME: &str = "9dfdffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

fn curve() -> Gc256a {
    Curve::new(&GC256A)
}

fn encoded(point: &Point<LIMBS>) -> Result<Vec<u8>, CryptoError> {
    let mut out = vec![0; Gc256a::POINT_BYTES];
    Gc256a::encode(point, &mut out).map(|()| out)
}

fn order() -> U256 {
    U256::from_be_hex(GC256A.q)
}

#[test]
fn scalars_one_two_q_minus_one_and_q() {
    let curve = curve();
    let base = curve.decode(&hex(BASE)).unwrap();
    assert_eq!(encoded(&curve.multiply(&base, &U256::ONE)), Ok(hex(BASE)));
    assert_eq!(encoded(&curve.multiply(&base, &U256::from_u8(TWO))), Ok(hex(TWICE_BASE)));
    let negated = [hex(BASE)[..Gc256a::BYTES].to_vec(), hex(NEGATED_BASE_Y)].concat();
    let below_order = order().wrapping_sub(&U256::ONE);
    assert_eq!(encoded(&curve.multiply(&base, &below_order)), Ok(negated));
    assert_eq!(encoded(&curve.multiply(&base, &order())), Err(CryptoError::Encoding), "q P is at infinity");
    let mut scalar = Uint::ZERO;
    assert_eq!(curve.private_scalar(below_order.to_le_bytes().as_slice(), &mut scalar), Ok(()));
    assert_eq!(scalar, below_order);
    assert_eq!(curve.private_scalar(order().to_le_bytes().as_slice(), &mut scalar), Err(CryptoError::NotAKey));
    assert_eq!(scalar, Uint::ZERO);
    assert_eq!(curve.private_scalar(&[0; Gc256a::BYTES], &mut scalar), Err(CryptoError::NotAKey));
}

#[test]
fn sums_with_itself_with_its_negation_and_with_infinity() {
    let curve = curve();
    let base = curve.decode(&hex(BASE)).unwrap();
    let negated = curve.decode(&[hex(BASE)[..Gc256a::BYTES].to_vec(), hex(NEGATED_BASE_Y)].concat()).unwrap();
    let infinity = curve.infinity();
    assert_eq!(encoded(&curve.add(&base, &base)), Ok(hex(TWICE_BASE)));
    assert_eq!(encoded(&curve.add(&base, &negated)), Err(CryptoError::Encoding));
    assert_eq!(encoded(&curve.add(&base, &infinity)), Ok(hex(BASE)));
    assert_eq!(encoded(&curve.add(&infinity, &base)), Ok(hex(BASE)));
    assert_eq!(encoded(&curve.add(&infinity, &infinity)), Err(CryptoError::Encoding));
}

/// The points of small order are on the curve, but they are no key: `Decap` with one refuses,
/// and no signature verifies under one.
#[test]
fn points_of_small_order_are_refused_as_keys() {
    const SEED_BYTE: u8 = 7;
    let curve = curve();
    let crypto = suite_crypto(CipherSuite::Gost256Gost512KuznyechikMgmStreebog256).unwrap();
    let lengths = crypto.private_lengths();
    let (mut private, mut public) = (vec![0; lengths.kem_private_key], vec![0; Gc256a::POINT_BYTES]);
    crypto.kem_derive_key_pair(&vec![SEED_BYTE; lengths.kem_seed], &mut private, &mut public).unwrap();
    let sizes = lengths.signature(Signer::Device);
    let (mut signing, mut verifying) = (vec![0; sizes.private_key], vec![0; Gc256a::POINT_BYTES]);
    crypto.signature_key_pair(Signer::Device, &vec![SEED_BYTE; sizes.candidate], &mut signing, &mut verifying).unwrap();
    let message: &[&[u8]] = &[b"signature content"];
    let mut signature = vec![0; Gc256a::POINT_BYTES];
    crypto.sign(Signer::Device, &signing, message, &vec![SEED_BYTE; sizes.randomness], &mut signature).unwrap();
    for small in [ORDER_TWO, ORDER_FOUR, ORDER_FOUR_NEGATED] {
        let point = hex(small);
        curve.decode(&point).unwrap();
        assert!(curve.verifying_key(&point).is_err());
        assert!(crypto.verify(Signer::Device, &point, message, &signature).is_err());
        let mut shared = [0; Gc256a::BYTES];
        assert_eq!(crypto.kem_decap(&point, &private, &public, &mut shared), Err(CryptoError::Decap));
    }
}

/// A coordinate equal to `p` or above it is refused, even when it stands for a coordinate of a
/// point of the curve.
#[test]
fn coordinates_from_p_up_are_refused() {
    let curve = curve();
    let point = hex(SMALL_X_POINT);
    curve.decode(&point).unwrap();
    let (_, y) = point.split_at(Gc256a::BYTES);
    let above = [hex(SMALL_X_PLUS_PRIME), y.to_vec()].concat();
    assert_eq!(curve.decode(&above).err(), Some(CryptoError::Encoding));
    let at_prime = [hex(FIELD_PRIME), y.to_vec()].concat();
    assert_eq!(curve.decode(&at_prime).err(), Some(CryptoError::Encoding));
    let order_two = hex(ORDER_TWO);
    let (x, _) = order_two.split_at(Gc256a::BYTES);
    let y_at_prime = [x.to_vec(), hex(FIELD_PRIME)].concat();
    assert_eq!(curve.decode(&y_at_prime).err(), Some(CryptoError::Encoding));
}

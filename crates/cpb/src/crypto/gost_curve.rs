// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The elliptic curves of GOST R 34.10-2012 that suite 0x0005 uses (format 4.7): signatures of
//! RFC 7091, Section 6, and the ECDHE of RFC 9367, Section 6.1.1.
//!
//! - A curve is `y^2 = x^3 + a x + b` over the prime field of `p`, with a subgroup of prime order
//!   `q` and the cofactor `h = m / q` (RFC 7836, Appendix A).
//! - Points are kept in projective coordinates and added by the complete formulas of
//!   Renes, Costello and Batina, "Complete addition formulas for prime order elliptic curves",
//!   EUROCRYPT 2016, Algorithm 1 (any `a`). On a curve with points of order 2 they fail only for
//!   two points whose difference has order 2; every sum here is of two points whose difference is
//!   in the subgroup of order `q`, or a doubling, so none of them fails (see [`Curve::multiply`]).
//! - A scalar multiple is taken by a Montgomery ladder over every bit of the scalar, with the
//!   same operations whatever its value; the arithmetic is that of `crypto-bigint`, whose
//!   Montgomery forms, inversion and reduction run in time that does not depend on the values.
//! - Coordinates, scalars and the two halves of a signature travel little-endian (RFC 9215,
//!   Section 4.3; RFC 9367, Section 5.3).

use crypto_bigint::ctutils::{CtEq, CtLt, CtSelect};
use crypto_bigint::modular::{FixedMontyForm, FixedMontyParams};
use crypto_bigint::{Choice, NonZero, Odd, Uint};
use zeroize::Zeroizing;

use super::CryptoError;

/// The ladder steps of [`Curve::multiply`] that a scalar of `Uint<LIMBS>` takes: one for each bit.
const fn ladder_steps<const LIMBS: usize>() -> u32 {
    Uint::<LIMBS>::BITS
}

/// A point in projective coordinates `(X : Y : Z)`, `(x, y) = (X / Z, Y / Z)`; the point at
/// infinity is `(0 : 1 : 0)`.
#[derive(Clone, Copy)]
pub(super) struct Point<const LIMBS: usize> {
    x: FixedMontyForm<LIMBS>,
    y: FixedMontyForm<LIMBS>,
    z: FixedMontyForm<LIMBS>,
}

impl<const LIMBS: usize> Point<LIMBS> {
    /// Swaps `self` and `other` if `choice` is true, with the same operations either way.
    fn swap_if(&mut self, other: &mut Self, choice: Choice) {
        self.x.ct_swap(&mut other.x, choice);
        self.y.ct_swap(&mut other.y, choice);
        self.z.ct_swap(&mut other.z, choice);
    }
}

impl<const LIMBS: usize> zeroize::Zeroize for Point<LIMBS> {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}

/// The values a curve is given by (RFC 7836, Appendix A; RFC 4357, Section 11.4).
pub(super) struct CurveValues<'v> {
    /// `p`, `a`, `b`, `q` and the coordinates of the base point, each as big-endian hexadecimal
    /// digits of the width of the curve.
    pub(super) p: &'v str,
    pub(super) a: &'v str,
    pub(super) b: &'v str,
    pub(super) q: &'v str,
    pub(super) x: &'v str,
    pub(super) y: &'v str,
    /// `log2(h)`: the doublings that take a point into the subgroup of order `q`; 0 when `h = 1`.
    pub(super) cofactor_doublings: u32,
}

/// A curve of GOST R 34.10-2012 over a field of `Uint<LIMBS>`.
pub(super) struct Curve<const LIMBS: usize> {
    field: FixedMontyParams<LIMBS>,
    a: FixedMontyForm<LIMBS>,
    b: FixedMontyForm<LIMBS>,
    /// `3 b`, as Algorithm 1 of Renes, Costello and Batina takes it.
    b3: FixedMontyForm<LIMBS>,
    order: NonZero<Uint<LIMBS>>,
    scalars: FixedMontyParams<LIMBS>,
    base: Point<LIMBS>,
    cofactor_doublings: u32,
}

impl<const LIMBS: usize> Curve<LIMBS> {
    /// The curve of `values`.
    ///
    /// # Panics
    ///
    /// In constant evaluation only, if a value has not the width of the curve or `p` or `q` is
    /// even: a curve of this crate that does so does not compile.
    pub(super) const fn new(values: &CurveValues<'_>) -> Self {
        let field = FixedMontyParams::new(Odd::<Uint<LIMBS>>::from_be_hex(values.p));
        let a = FixedMontyForm::new(&Uint::from_be_hex(values.a), &field);
        let b = FixedMontyForm::new(&Uint::from_be_hex(values.b), &field);
        let order = Odd::<Uint<LIMBS>>::from_be_hex(values.q);
        Self {
            field,
            a,
            b,
            b3: b.add(&b).add(&b),
            order: NonZero::<Uint<LIMBS>>::from_be_hex(values.q),
            scalars: FixedMontyParams::new(order),
            base: Point {
                x: FixedMontyForm::new(&Uint::from_be_hex(values.x), &field),
                y: FixedMontyForm::new(&Uint::from_be_hex(values.y), &field),
                z: FixedMontyForm::one(&field),
            },
            cofactor_doublings: values.cofactor_doublings,
        }
    }

    /// Bytes of a coordinate and of a scalar.
    pub(super) const BYTES: usize = Uint::<LIMBS>::BYTES;
    /// Bytes of an encoded point, `x | y`.
    pub(super) const POINT_BYTES: usize = 2 * Uint::<LIMBS>::BYTES;

    /// The point at infinity, `(0 : 1 : 0)`.
    const fn infinity(&self) -> Point<LIMBS> {
        Point {
            x: FixedMontyForm::zero(&self.field),
            y: FixedMontyForm::one(&self.field),
            z: FixedMontyForm::zero(&self.field),
        }
    }

    /// `P + Q`: Algorithm 1 of Renes, Costello and Batina, step for step, for any `a`.
    fn add(&self, first: &Point<LIMBS>, second: &Point<LIMBS>) -> Point<LIMBS> {
        let (x1, y1, z1) = (first.x, first.y, first.z);
        let (x2, y2, z2) = (second.x, second.y, second.z);
        let mut t0 = x1.mul(&x2);
        let mut t1 = y1.mul(&y2);
        let mut t2 = z1.mul(&z2);
        let mut t3 = x1.add(&y1);
        let mut t4 = x2.add(&y2);
        t3 = t3.mul(&t4);
        t4 = t0.add(&t1);
        t3 = t3.sub(&t4);
        t4 = x1.add(&z1);
        let mut t5 = x2.add(&z2);
        t4 = t4.mul(&t5);
        t5 = t0.add(&t2);
        t4 = t4.sub(&t5);
        t5 = y1.add(&z1);
        let mut x3 = y2.add(&z2);
        t5 = t5.mul(&x3);
        x3 = t1.add(&t2);
        t5 = t5.sub(&x3);
        let mut z3 = self.a.mul(&t4);
        x3 = self.b3.mul(&t2);
        z3 = x3.add(&z3);
        x3 = t1.sub(&z3);
        z3 = t1.add(&z3);
        let mut y3 = x3.mul(&z3);
        t1 = t0.add(&t0);
        t1 = t1.add(&t0);
        t2 = self.a.mul(&t2);
        t4 = self.b3.mul(&t4);
        t1 = t1.add(&t2);
        t2 = t0.sub(&t2);
        t2 = self.a.mul(&t2);
        t4 = t4.add(&t2);
        t0 = t1.mul(&t4);
        y3 = y3.add(&t0);
        t0 = t5.mul(&t4);
        x3 = t3.mul(&x3);
        x3 = x3.sub(&t0);
        t0 = t3.mul(&t1);
        z3 = t5.mul(&z3);
        z3 = z3.add(&t0);
        Point { x: x3, y: y3, z: z3 }
    }

    /// `scalar · point` by a Montgomery ladder over every bit of `scalar`.
    ///
    /// The two points of the ladder always differ by `point`, so each sum is exception-free when
    /// `point` is not of order 2: a caller passes a point of the subgroup of order `q`, or checks
    /// first that its y coordinate is not zero.
    fn multiply(&self, point: &Point<LIMBS>, scalar: &Uint<LIMBS>) -> Point<LIMBS> {
        let mut low = self.infinity();
        let mut high = *point;
        let mut bit = ladder_steps::<LIMBS>();
        while let Some(next) = bit.checked_sub(1) {
            bit = next;
            let set = scalar.bit(bit);
            low.swap_if(&mut high, set);
            high = self.add(&low, &high);
            low = self.add(&low, &low);
            low.swap_if(&mut high, set);
        }
        zeroize::Zeroize::zeroize(&mut high);
        low
    }

    /// `h · point`, a point of the subgroup of order `q` (RFC 9367, Section 6.1.1, step 6).
    fn clear_cofactor(&self, point: &Point<LIMBS>) -> Point<LIMBS> {
        let mut result = *point;
        for _ in 0..self.cofactor_doublings {
            result = self.add(&result, &result);
        }
        result
    }

    /// Reads `x | y`, each little-endian: both below `p` and the point on the curve, else
    /// [`CryptoError::Encoding`].
    pub(super) fn decode(&self, bytes: &[u8]) -> Result<Point<LIMBS>, CryptoError> {
        if bytes.len() != Self::POINT_BYTES {
            return Err(CryptoError::Length);
        }
        let (x_bytes, y_bytes) = bytes.split_at(Self::BYTES);
        let (x, y) = (Uint::<LIMBS>::from_le_slice(x_bytes), Uint::<LIMBS>::from_le_slice(y_bytes));
        let modulus = *self.field.modulus().as_ref();
        if !x.ct_lt(&modulus).and(y.ct_lt(&modulus)).to_bool() {
            return Err(CryptoError::Encoding);
        }
        let x = FixedMontyForm::new(&x, &self.field);
        let y = FixedMontyForm::new(&y, &self.field);
        let right = x.square().mul(&x).add(&self.a.mul(&x)).add(&self.b);
        if !y.square().ct_eq(&right).to_bool() {
            return Err(CryptoError::Encoding);
        }
        Ok(Point { x, y, z: FixedMontyForm::one(&self.field) })
    }

    /// The affine coordinates of `point`, or [`CryptoError::Encoding`] for the point at infinity.
    fn affine(point: &Point<LIMBS>) -> Result<(Uint<LIMBS>, Uint<LIMBS>), CryptoError> {
        let inverse = point.z.invert().into_option().ok_or(CryptoError::Encoding)?;
        Ok((point.x.mul(&inverse).retrieve(), point.y.mul(&inverse).retrieve()))
    }

    /// Writes `x | y` of `point`, each little-endian.
    fn encode(point: &Point<LIMBS>, out: &mut [u8]) -> Result<(), CryptoError> {
        if out.len() != Self::POINT_BYTES {
            return Err(CryptoError::Length);
        }
        let (x, y) = Self::affine(point)?;
        let (x_out, y_out) = out.split_at_mut(Self::BYTES);
        x_out.copy_from_slice(x.to_le_bytes().as_slice());
        y_out.copy_from_slice(y.to_le_bytes().as_slice());
        Ok(())
    }

    /// A scalar from `0 < d < q`, little-endian, else [`CryptoError::NotAKey`].
    pub(super) fn private_scalar(&self, bytes: &[u8]) -> Result<Zeroizing<Uint<LIMBS>>, CryptoError> {
        if bytes.len() != Self::BYTES {
            return Err(CryptoError::Length);
        }
        let scalar = Zeroizing::new(Uint::<LIMBS>::from_le_slice(bytes));
        let in_range = scalar.ct_lt(&self.order.get_copy()).and(scalar.is_nonzero());
        if in_range.to_bool() { Ok(scalar) } else { Err(CryptoError::NotAKey) }
    }

    /// Writes the public key `d · P` of the private scalar `private`.
    pub(super) fn public_key(&self, private: &Uint<LIMBS>, out: &mut [u8]) -> Result<(), CryptoError> {
        Self::encode(&self.multiply(&self.base, private), out)
    }

    /// The x coordinate, little-endian, of `(h · d) · Q` (RFC 9367, Section 6.1.1, steps 6 to 8),
    /// written into `out`: [`CryptoError::Encoding`] if `public` is not a point of the curve or
    /// the shared point is the point at infinity.
    pub(super) fn shared_x(&self, private: &Uint<LIMBS>, public: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
        if out.len() != Self::BYTES {
            return Err(CryptoError::Length);
        }
        let peer = self.clear_cofactor(&self.decode(public)?);
        let shared = Zeroizing::new(self.multiply(&peer, private));
        let (x, y) = Self::affine(&shared)?;
        let (x, _) = (Zeroizing::new(x), Zeroizing::new(y));
        out.copy_from_slice(x.to_le_bytes().as_slice());
        Ok(())
    }

    /// `e`: the hash read as an integer, little-endian, modulo `q`, and 1 in place of 0
    /// (RFC 7091, Section 6.1, step 2).
    pub(super) fn digest_scalar(&self, digest: &[u8]) -> Result<Uint<LIMBS>, CryptoError> {
        if digest.len() != Self::BYTES {
            return Err(CryptoError::Length);
        }
        let reduced = Uint::rem_wide((Uint::<LIMBS>::from_le_slice(digest), Uint::ZERO), &self.order);
        Ok(Uint::ct_select(&reduced, &Uint::ONE, reduced.is_nonzero().not()))
    }

    /// A scalar modulo `q` in Montgomery form.
    const fn scalar(&self, value: &Uint<LIMBS>) -> FixedMontyForm<LIMBS> {
        FixedMontyForm::new(value, &self.scalars)
    }

    /// `x mod q` of the affine x coordinate of `point`.
    fn x_mod_order(&self, point: &Point<LIMBS>) -> Result<Uint<LIMBS>, CryptoError> {
        let (x, _) = Self::affine(point)?;
        Ok(Uint::rem_wide((x, Uint::ZERO), &self.order))
    }

    /// `(r, s)` of RFC 7091, Section 6.1, steps 4 to 6, for the private scalar `private`, `e` of
    /// [`Self::digest_scalar`] and `k` from `nonce`, twice the bytes of a scalar from the generator
    /// of the core, read little-endian and reduced modulo `q`. [`CryptoError::Sign`] if `k`, `r`
    /// or `s` is zero, which happens with a probability of about `1 / q`: the caller signs again
    /// with new bytes.
    pub(super) fn sign_digest(
        &self,
        private: &Uint<LIMBS>,
        digest: &Uint<LIMBS>,
        nonce: &[u8],
        signature: &mut [u8],
    ) -> Result<(), CryptoError> {
        if nonce.len() != Self::POINT_BYTES || signature.len() != Self::POINT_BYTES {
            return Err(CryptoError::Length);
        }
        let (low, high) = nonce.split_at(Self::BYTES);
        let k = Zeroizing::new(Uint::rem_wide(
            (Uint::<LIMBS>::from_le_slice(low), Uint::<LIMBS>::from_le_slice(high)),
            &self.order,
        ));
        self.sign_with_k(private, digest, &k, signature)
    }

    /// `(r, s)` with the given `k`, `0 < k < q`, written `r | s`, each little-endian.
    pub(super) fn sign_with_k(
        &self,
        private: &Uint<LIMBS>,
        digest: &Uint<LIMBS>,
        k: &Uint<LIMBS>,
        signature: &mut [u8],
    ) -> Result<(), CryptoError> {
        if signature.len() != Self::POINT_BYTES {
            return Err(CryptoError::Length);
        }
        if k.is_nonzero().not().to_bool() {
            return Err(CryptoError::Sign);
        }
        let r = self.x_mod_order(&Zeroizing::new(self.multiply(&self.base, k)))?;
        let s = self
            .scalar(&r)
            .mul(&Zeroizing::new(self.scalar(private)))
            .add(&Zeroizing::new(self.scalar(k)).mul(&self.scalar(digest)))
            .retrieve();
        if r.is_nonzero().and(s.is_nonzero()).not().to_bool() {
            return Err(CryptoError::Sign);
        }
        let (r_out, s_out) = signature.split_at_mut(Self::BYTES);
        r_out.copy_from_slice(r.to_le_bytes().as_slice());
        s_out.copy_from_slice(s.to_le_bytes().as_slice());
        Ok(())
    }

    /// A public key that may verify: a point of the curve, and of the subgroup of order `q` when
    /// the cofactor is not 1, else [`CryptoError::Encoding`].
    pub(super) fn verifying_key(&self, public: &[u8]) -> Result<Point<LIMBS>, CryptoError> {
        let point = self.decode(public)?;
        if self.cofactor_doublings > 0 {
            // A point of order 2 has y = 0 and is in no subgroup of odd order; any other point
            // makes the ladder exception-free.
            let order_two = point.y.ct_eq(&FixedMontyForm::zero(&self.field));
            let multiple = self.multiply(&point, &self.order.get_copy());
            let not_infinity = multiple.z.ct_eq(&FixedMontyForm::zero(&self.field)).not();
            if order_two.or(not_infinity).to_bool() {
                return Err(CryptoError::Encoding);
            }
        }
        Ok(point)
    }

    /// Checks `r | s` against `public` and `e` (RFC 7091, Section 6.2): [`CryptoError::Verify`]
    /// unless `0 < r < q`, `0 < s < q` and `x(z1 P + z2 Q) mod q = r`.
    pub(super) fn verify_digest(
        &self,
        public: &Point<LIMBS>,
        digest: &Uint<LIMBS>,
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        if signature.len() != Self::POINT_BYTES {
            return Err(CryptoError::Encoding);
        }
        let (r_bytes, s_bytes) = signature.split_at(Self::BYTES);
        let (r, s) = (Uint::<LIMBS>::from_le_slice(r_bytes), Uint::<LIMBS>::from_le_slice(s_bytes));
        let order = &self.order.get_copy();
        let in_range = r.is_nonzero().and(r.ct_lt(order)).and(s.is_nonzero()).and(s.ct_lt(order));
        if !in_range.to_bool() {
            return Err(CryptoError::Verify);
        }
        let inverse = self.scalar(digest).invert().into_option().ok_or(CryptoError::Verify)?;
        let z1 = self.scalar(&s).mul(&inverse).retrieve();
        let z2 = self.scalar(&r).mul(&inverse).neg().retrieve();
        let sum = self.add(&self.multiply(&self.base, &z1), &self.multiply(public, &z2));
        let found = self.x_mod_order(&sum).map_err(|_| CryptoError::Verify)?;
        if found.ct_eq(&r).to_bool() { Ok(()) } else { Err(CryptoError::Verify) }
    }
}

#[cfg(test)]
mod tests {
    //! Edge values of the arithmetic on GC256A, each against a value computed separately with the
    //! affine group law (RFC 7091, Section 5) in plain integers, written here as little-endian
    //! hexadecimal.

    use crypto_bigint::U256;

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
        assert!(curve.private_scalar(below_order.to_le_bytes().as_slice()).is_ok());
        assert_eq!(curve.private_scalar(order().to_le_bytes().as_slice()).err(), Some(CryptoError::NotAKey));
        assert_eq!(curve.private_scalar(&[0; Gc256a::BYTES]).err(), Some(CryptoError::NotAKey));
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
        crypto
            .signature_key_pair(Signer::Device, &vec![SEED_BYTE; sizes.candidate], &mut signing, &mut verifying)
            .unwrap();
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
}

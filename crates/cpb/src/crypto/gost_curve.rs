// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The elliptic curves of GOST R 34.10-2012 that suite 0x0005 uses (format 4.7): signatures of
//! RFC 7091, Section 6, the ECDHE of RFC 9367, Section 6.1.1, and the points of SESPAKE
//! (RFC 8133; format 8.6).
//!
//! - A curve is `y^2 = x^3 + a x + b` over the prime field of `p`, with a subgroup of prime order
//!   `q` and the cofactor `h = m / q` (RFC 7836, Appendix A).
//! - Points are kept in projective coordinates and added by the complete formulas of
//!   Renes, Costello and Batina, "Complete addition formulas for prime order elliptic curves",
//!   EUROCRYPT 2016, Algorithm 1 (any `a`). On a curve with points of order 2 they fail only for
//!   two points whose difference has order 2; every sum here is of two points whose difference is
//!   in the subgroup of order `q`, or a doubling, so none of them fails (see [`Curve::multiply`]).
//!   The one exception is a sum with a share of SESPAKE (see [`Curve::add`]).
//! - A scalar multiple is taken by a Montgomery ladder over every bit of the scalar, with the
//!   same operations whatever its value; the arithmetic is that of `crypto-bigint`, whose
//!   Montgomery forms, inversion and reduction run in time that does not depend on the values.
//! - Coordinates, scalars and the two halves of a signature travel little-endian (RFC 9215,
//!   Section 4.3; RFC 9367, Section 5.3).

use crypto_bigint::ctutils::{CtEq, CtLt, CtSelect};
use crypto_bigint::modular::{FixedMontyForm, FixedMontyParams};
use crypto_bigint::{Choice, Limb, NonZero, Odd, Uint};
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
    /// `other` in place of `self` if `choice` is true, with the same operations either way.
    pub(super) fn select(&self, other: &Self, choice: Choice) -> Self {
        Self {
            x: self.x.ct_select(&other.x, choice),
            y: self.y.ct_select(&other.y, choice),
            z: self.z.ct_select(&other.z, choice),
        }
    }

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
    ///
    /// For two points whose difference has order 2 all three coordinates of the result are zero, and
    /// [`Self::is_infinity`] holds for it and for every multiple of it.
    pub(super) fn add(&self, first: &Point<LIMBS>, second: &Point<LIMBS>) -> Point<LIMBS> {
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
    pub(super) fn multiply(&self, point: &Point<LIMBS>, scalar: &Uint<LIMBS>) -> Point<LIMBS> {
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
    pub(super) fn clear_cofactor(&self, point: &Point<LIMBS>) -> Point<LIMBS> {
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
        let inverse = Zeroizing::new(point.z.invert().into_option().ok_or(CryptoError::Encoding)?);
        Ok((point.x.mul(&inverse).retrieve(), point.y.mul(&inverse).retrieve()))
    }

    /// The base point `P`.
    pub(super) const fn base(&self) -> &Point<LIMBS> {
        &self.base
    }

    /// `-point`.
    pub(super) const fn negate(point: &Point<LIMBS>) -> Point<LIMBS> {
        Point { x: point.x, y: point.y.neg(), z: point.z }
    }

    /// Whether `point` is the point at infinity.
    pub(super) fn is_infinity(&self, point: &Point<LIMBS>) -> Choice {
        point.z.ct_eq(&FixedMontyForm::zero(&self.field))
    }

    /// The scalar of `low | high`, each of the bytes of a scalar and little-endian, modulo `q`.
    pub(super) fn reduce_scalar(&self, low: &[u8], high: &[u8]) -> Result<Zeroizing<Uint<LIMBS>>, CryptoError> {
        if low.len() != Self::BYTES || high.len() != Self::BYTES {
            return Err(CryptoError::Length);
        }
        let wide = Zeroizing::new((Uint::<LIMBS>::from_le_slice(low), Uint::<LIMBS>::from_le_slice(high)));
        Ok(Zeroizing::new(Uint::rem_wide(*wide, &self.order)))
    }

    /// `h * scalar mod q`, `h` being the cofactor.
    pub(super) fn times_cofactor(&self, scalar: &Uint<LIMBS>) -> Zeroizing<Uint<LIMBS>> {
        let mut multiple = Zeroizing::new(self.scalar(scalar));
        for _ in 0..self.cofactor_doublings {
            *multiple = multiple.double();
        }
        Zeroizing::new(multiple.retrieve())
    }

    /// Writes `x | y` of `point`, each little-endian.
    pub(super) fn encode(point: &Point<LIMBS>, out: &mut [u8]) -> Result<(), CryptoError> {
        if out.len() != Self::POINT_BYTES {
            return Err(CryptoError::Length);
        }
        // A point may be a secret, as the one a key of a short code is made from: every copy of its
        // coordinates here is erased when dropped.
        let (x, y) = Self::affine(point)?;
        let (x, y) = (Zeroizing::new(x), Zeroizing::new(y));
        let (x_out, y_out) = out.split_at_mut(Self::BYTES);
        x_out.copy_from_slice(Zeroizing::new(x.to_le_bytes()).as_slice());
        y_out.copy_from_slice(Zeroizing::new(y.to_le_bytes()).as_slice());
        Ok(())
    }

    /// Writes a scalar from `0 < d < q`, little-endian, into `scalar`, else [`CryptoError::NotAKey`] and
    /// zero. It is made in the place of the caller, who erases it: a scalar that is returned leaves a copy
    /// of itself.
    pub(super) fn private_scalar(&self, bytes: &[u8], scalar: &mut Uint<LIMBS>) -> Result<(), CryptoError> {
        if bytes.len() != Self::BYTES {
            return Err(CryptoError::Length);
        }
        for (limb, bytes) in scalar.as_mut_limbs().iter_mut().zip(bytes.chunks_exact(Limb::BYTES)) {
            *limb = Limb::from_le_bytes(bytes.try_into().map_err(|_| CryptoError::Length)?);
        }
        let in_range = scalar.ct_lt(&self.order.get_copy()).and(scalar.is_nonzero());
        if in_range.to_bool() {
            return Ok(());
        }
        zeroize::Zeroize::zeroize(scalar);
        Err(CryptoError::NotAKey)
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
        out.copy_from_slice(Zeroizing::new(x.to_le_bytes()).as_slice());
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
    #[cfg(any(test, feature = "key-in-library"))]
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
    #[cfg(any(test, feature = "key-in-library"))]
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
        // Each product gives the private key or k from public values: erased when dropped.
        let first = Zeroizing::new(self.scalar(&r).mul(&Zeroizing::new(self.scalar(private))));
        let second = Zeroizing::new(Zeroizing::new(self.scalar(k)).mul(&self.scalar(digest)));
        let s = first.add(&second).retrieve();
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
mod tests;

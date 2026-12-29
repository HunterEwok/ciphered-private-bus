// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! SPAKE2+ (RFC 9383), which checks a short bootstrapping code in the suites 0x0001 to 0x0004
//! (format 8.6): on P-256 with SHA-256 in the suites 0x0001 to 0x0003, on P-384 with SHA-512 in
//! suite 0x0004.
//!
//! - The host is the Prover and keeps `w0` and `w1`; the new device is the Verifier and keeps `w0`
//!   and `L = w1*P`. Both curves have the cofactor 1, so every point of the curve but the point at
//!   infinity is in the group.
//! - The arithmetic is that of the `p256` and `p384` crates: complete addition formulas, scalar
//!   multiples by a table read whole for each digit, reduction by one subtraction that is always
//!   made. No branch and no address depends on a secret.
//! - A received share is an uncompressed point with both coordinates below the prime of the field
//!   and on the curve. A share that is `w0*M` or `w0*N` makes `Z` the point at infinity and is
//!   refused like one that is no point (RFC 9383, Section 6).

use core::marker::PhantomData;
use core::num::NonZeroU32;
use core::ops::{Add, Mul, Sub};

use hmac::digest::FixedOutput;
use hmac::{Hmac, KeyInit, Mac};
#[cfg(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003"))]
use p256::elliptic_curve;
#[cfg(not(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003")))]
use p384::elliptic_curve;
use sha2::Digest;
use zeroize::Zeroizing;

use elliptic_curve::ops::Reduce;
use elliptic_curve::point::AffineCoordinates;
use elliptic_curve::{CurveArithmetic, FieldBytes, Group};

use super::hmac_kdf::{hkdf_expand, hkdf_extract, hmac_into};
use super::pbkdf2::pbkdf2;
use super::short_code::{
    MAX_SHORT_CODE_TAG, ShortCodeCrypto, ShortCodeKeys, ShortCodeLengths, ShortCodeTranscript, secret,
};
use super::{CryptoError, equal_in_constant_time};

/// The first byte of an uncompressed point (SEC 1, Section 2.3.3).
const UNCOMPRESSED_POINT: u8 = 0x04;
/// Bytes of a random or stretched value beyond those of a scalar: `k = 64` bits, which make the bias
/// of its reduction at most `2^-64` (RFC 9383, Section 3.2; FIPS 186-5, Appendix A.2.1).
const EXTRA_BYTES: usize = 8;
/// Bytes of an uncompressed point of the larger curve, P-384.
const MAX_POINT: usize = 97;
/// Bytes of `len(S)` (RFC 9383, Section 3).
const LENGTH_BYTES: usize = 8;
/// The decimal digits of a short bootstrapping code checked with SPAKE2+ (format 8.6).
const CODE_DIGITS: usize = 8;
/// Bytes of the input of PBKDF2: `len(pw) || pw || len(nil) || len(nil)` (format 8.6).
const PASSWORD_INPUT: usize = 32;
/// Bytes of `w0s || w1s` for the larger curve.
const MAX_STRETCHED: usize = 112;
/// The labels of the key schedule (RFC 9383, Section 3.4).
const CONFIRMATION_KEYS: &[u8] = b"ConfirmationKeys";
const SHARED_KEY: &[u8] = b"SharedKey";
/// Bytes of `K_confirmP || K_confirmV` for the longer hash.
const MAX_CONFIRMATION_KEYS: usize = 128;

/// A ciphersuite of SPAKE2+ (RFC 9383, Section 4).
pub(super) trait Spake2PlusSuite {
    /// `G`, with its generator `P` and its order `p`.
    type Curve: CurveArithmetic;
    /// `Hash`.
    type Hash: Digest;
    /// `MAC`, which is also the one of `KDF` and of PBKDF2 (format 8.6).
    type Mac: Mac + KeyInit + FixedOutput + Clone;
    /// Bytes of a scalar and of a coordinate.
    const SCALAR: usize;
    /// Bytes of an uncompressed point, Npe.
    const POINT: usize;
    /// Bytes of a hash output, Npc.
    const HASH: usize;
    /// The points `M` and `N`, uncompressed.
    const M: &'static [u8];
    const N: &'static [u8];
}

/// SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256.
#[cfg(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003"))]
pub(super) struct P256Sha256;

#[cfg(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003"))]
impl Spake2PlusSuite for P256Sha256 {
    type Curve = p256::NistP256;
    type Hash = sha2::Sha256;
    type Mac = Hmac<sha2::Sha256>;
    const SCALAR: usize = 32;
    const POINT: usize = 65;
    const HASH: usize = 32;
    const M: &'static [u8] = &[
        0x04, 0x88, 0x6E, 0x2F, 0x97, 0xAC, 0xE4, 0x6E, 0x55, 0xBA, 0x9D, 0xD7, 0x24, 0x25, 0x79, 0xF2, 0x99, 0x3B,
        0x64, 0xE1, 0x6E, 0xF3, 0xDC, 0xAB, 0x95, 0xAF, 0xD4, 0x97, 0x33, 0x3D, 0x8F, 0xA1, 0x2F, 0x5F, 0xF3, 0x55,
        0x16, 0x3E, 0x43, 0xCE, 0x22, 0x4E, 0x0B, 0x0E, 0x65, 0xFF, 0x02, 0xAC, 0x8E, 0x5C, 0x7B, 0xE0, 0x94, 0x19,
        0xC7, 0x85, 0xE0, 0xCA, 0x54, 0x7D, 0x55, 0xA1, 0x2E, 0x2D, 0x20,
    ];
    const N: &'static [u8] = &[
        0x04, 0xD8, 0xBB, 0xD6, 0xC6, 0x39, 0xC6, 0x29, 0x37, 0xB0, 0x4D, 0x99, 0x7F, 0x38, 0xC3, 0x77, 0x07, 0x19,
        0xC6, 0x29, 0xD7, 0x01, 0x4D, 0x49, 0xA2, 0x4B, 0x4F, 0x98, 0xBA, 0xA1, 0x29, 0x2B, 0x49, 0x07, 0xD6, 0x0A,
        0xA6, 0xBF, 0xAD, 0xE4, 0x50, 0x08, 0xA6, 0x36, 0x33, 0x7F, 0x51, 0x68, 0xC6, 0x4D, 0x9B, 0xD3, 0x60, 0x34,
        0x80, 0x8C, 0xD5, 0x64, 0x49, 0x0B, 0x1E, 0x65, 0x6E, 0xDB, 0xE7,
    ];
}

/// The SPAKE2+ of the suites 0x0001 to 0x0003.
#[cfg(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003"))]
pub(super) static SPAKE2_PLUS_P256: Spake2Plus<P256Sha256> = Spake2Plus(PhantomData);

/// SPAKE2+-P384-SHA512-HKDF-SHA512-HMAC-SHA512.
#[cfg(feature = "suite-0x0004")]
pub(super) struct P384Sha512;

#[cfg(feature = "suite-0x0004")]
impl Spake2PlusSuite for P384Sha512 {
    type Curve = p384::NistP384;
    type Hash = sha2::Sha512;
    type Mac = Hmac<sha2::Sha512>;
    const SCALAR: usize = 48;
    const POINT: usize = MAX_POINT;
    const HASH: usize = MAX_SHORT_CODE_TAG;
    const M: &'static [u8] = &[
        0x04, 0x0F, 0xF0, 0x89, 0x5A, 0xE5, 0xEB, 0xF6, 0x18, 0x70, 0x80, 0xA8, 0x2D, 0x82, 0xB4, 0x2E, 0x27, 0x65,
        0xE3, 0xB2, 0xF8, 0x74, 0x9C, 0x7E, 0x05, 0xEB, 0xA3, 0x66, 0x43, 0x4B, 0x36, 0x3D, 0x3D, 0xC3, 0x6F, 0x15,
        0x31, 0x47, 0x39, 0x07, 0x4D, 0x2E, 0xB8, 0x61, 0x3F, 0xCE, 0xEC, 0x28, 0x53, 0x97, 0x59, 0x2C, 0x55, 0x79,
        0x7C, 0xDD, 0x77, 0xC0, 0x71, 0x5C, 0xB7, 0xDF, 0x21, 0x50, 0x22, 0x0A, 0x01, 0x19, 0x86, 0x64, 0x86, 0xAF,
        0x42, 0x34, 0xF3, 0x90, 0xAA, 0xD1, 0xF6, 0xAD, 0xDD, 0xE5, 0x93, 0x09, 0x09, 0xAD, 0xC6, 0x7A, 0x1F, 0xC0,
        0xC9, 0x9B, 0xA3, 0xD5, 0x2D, 0xC5, 0xDD,
    ];
    const N: &'static [u8] = &[
        0x04, 0xC7, 0x2C, 0xF2, 0xE3, 0x90, 0x85, 0x3A, 0x1C, 0x1C, 0x4A, 0xD8, 0x16, 0xA6, 0x2F, 0xD1, 0x58, 0x24,
        0xF5, 0x60, 0x78, 0x91, 0x8F, 0x43, 0xF9, 0x22, 0xCA, 0x21, 0x51, 0x8F, 0x9C, 0x54, 0x3B, 0xB2, 0x52, 0xC5,
        0x49, 0x02, 0x14, 0xCF, 0x9A, 0xA3, 0xF0, 0xBA, 0xAB, 0x4B, 0x66, 0x5C, 0x10, 0xC3, 0x8B, 0x7D, 0x7F, 0x4E,
        0x7F, 0x32, 0x03, 0x17, 0xCD, 0x71, 0x73, 0x15, 0xA7, 0x97, 0xC7, 0xE0, 0x29, 0x33, 0xAE, 0xF6, 0x8B, 0x36,
        0x4C, 0xBF, 0x84, 0xEB, 0xC6, 0x19, 0xBE, 0xDB, 0xE2, 0x1F, 0xF5, 0xC6, 0x9E, 0xA0, 0xF1, 0xFE, 0xD5, 0xD7,
        0xE3, 0x20, 0x04, 0x18, 0x07, 0x3F, 0x40,
    ];
}

/// The SPAKE2+ of suite 0x0004.
#[cfg(feature = "suite-0x0004")]
pub(super) static SPAKE2_PLUS_P384: Spake2Plus<P384Sha512> = Spake2Plus(PhantomData);

/// SPAKE2+ in the ciphersuite `S`.
pub(super) struct Spake2Plus<S>(PhantomData<fn() -> S>);

type Point<S> = <<S as Spake2PlusSuite>::Curve as CurveArithmetic>::ProjectivePoint;
type Affine<S> = <<S as Spake2PlusSuite>::Curve as CurveArithmetic>::AffinePoint;
type Scalar<S> = <<S as Spake2PlusSuite>::Curve as CurveArithmetic>::Scalar;
type Bytes<S> = FieldBytes<<S as Spake2PlusSuite>::Curve>;

/// `len(slice) == expected`.
const fn check_length(slice: &[u8], expected: usize) -> Result<(), CryptoError> {
    if slice.len() == expected { Ok(()) } else { Err(CryptoError::Length) }
}

/// `value` as `len(S)`: eight bytes, little-endian (RFC 9383, Section 3).
fn length_prefix(value: &[u8]) -> Result<[u8; LENGTH_BYTES], CryptoError> {
    u64::try_from(value.len()).map(u64::to_le_bytes).map_err(|_| CryptoError::Length)
}

/// Adds `len(S) || S` to the hash of the transcript.
fn add_part<D: Digest>(transcript: &mut D, part: &[u8]) -> Result<(), CryptoError> {
    transcript.update(length_prefix(part)?);
    transcript.update(part);
    Ok(())
}

/// The four values that only the two sides know, in the order of the transcript.
struct SecretElements<'e, S: Spake2PlusSuite> {
    /// `Z` and `V`.
    common: [&'e Point<S>; 2],
    w0: &'e [u8],
}

impl<S: Spake2PlusSuite> Spake2Plus<S> {
    /// Bytes of a value that is reduced to a scalar: `w0s`, `w1s`, and the random bytes of `x` and
    /// `y`.
    const WIDE: usize = S::SCALAR.saturating_add(EXTRA_BYTES);

    /// The big-endian `bytes`, eight more than a scalar has, modulo the order of the group.
    fn reduce(bytes: &[u8]) -> Result<Zeroizing<Scalar<S>>, CryptoError> {
        let (high, low) = bytes.split_at_checked(EXTRA_BYTES).ok_or(CryptoError::Length)?;
        check_length(low, S::SCALAR)?;
        let high = Zeroizing::new(Self::scalar_of(high)?);
        let low = Zeroizing::new(Self::scalar_of(low)?);
        // `2^(8n)` for a scalar of `n` bytes, the weight of `high`, as the square of `2^(4n)`.
        let mut root = Bytes::<S>::default();
        let middle = S::SCALAR.div_euclid(HALVES).checked_sub(1).ok_or(CryptoError::Length)?;
        *root.get_mut(middle).ok_or(CryptoError::Length)? = 1;
        let root = <Scalar<S> as Reduce<Bytes<S>>>::reduce(&root);
        let shifted = Zeroizing::new(Mul::mul(*high, Mul::mul(root, root)));
        Ok(Zeroizing::new(Add::add(*shifted, *low)))
    }

    /// The big-endian `bytes`, at most as many as a scalar has, modulo the order of the group.
    fn scalar_of(bytes: &[u8]) -> Result<Scalar<S>, CryptoError> {
        let mut whole = Zeroizing::new(Bytes::<S>::default());
        let start = whole.len().checked_sub(bytes.len()).ok_or(CryptoError::Length)?;
        whole.get_mut(start..).ok_or(CryptoError::Length)?.copy_from_slice(bytes);
        Ok(<Scalar<S> as Reduce<Bytes<S>>>::reduce(&whole))
    }

    /// Reads an uncompressed point of the curve; every other encoding is refused, and so is the
    /// point at infinity, which has none.
    fn read_point(bytes: &[u8]) -> Result<Point<S>, CryptoError> {
        check_length(bytes, S::POINT)?;
        let (form, coordinates) = bytes.split_first().ok_or(CryptoError::Length)?;
        if *form != UNCOMPRESSED_POINT {
            return Err(CryptoError::Encoding);
        }
        let (x, y) = coordinates.split_at_checked(S::SCALAR).ok_or(CryptoError::Length)?;
        let (mut x_bytes, mut y_bytes) = (Bytes::<S>::default(), Bytes::<S>::default());
        x_bytes.copy_from_slice(x);
        y_bytes.copy_from_slice(y);
        let point = Affine::<S>::from_coordinates(&x_bytes, &y_bytes).into_option().ok_or(CryptoError::Encoding)?;
        Ok(point.into())
    }

    /// Writes `point` uncompressed, or refuses the point at infinity with `at_infinity`.
    fn write_point(point: &Point<S>, at_infinity: CryptoError, out: &mut [u8]) -> Result<(), CryptoError> {
        check_length(out, S::POINT)?;
        if bool::from(point.is_identity()) {
            return Err(at_infinity);
        }
        let affine: Zeroizing<Affine<S>> = Zeroizing::new((*point).into());
        let (form, coordinates) = out.split_first_mut().ok_or(CryptoError::Length)?;
        *form = UNCOMPRESSED_POINT;
        let (x, y) = coordinates.split_at_mut_checked(S::SCALAR).ok_or(CryptoError::Length)?;
        x.copy_from_slice(&Zeroizing::new(affine.x()));
        y.copy_from_slice(&Zeroizing::new(affine.y()));
        Ok(())
    }

    /// `scalar*point`.
    fn times(point: &Point<S>, scalar: &Scalar<S>) -> Zeroizing<Point<S>> {
        Zeroizing::new(Mul::mul(*point, *scalar))
    }

    /// `share - w0*blind`: `X - w0*M`, `Y - w0*N` (RFC 9383, Section 3.3).
    fn unblind(share: &Point<S>, blind: &[u8], w0: &Scalar<S>) -> Result<Zeroizing<Point<S>>, CryptoError> {
        let blinding = Self::times(&Self::read_point(blind)?, w0);
        Ok(Zeroizing::new(Sub::sub(*share, *blinding)))
    }

    /// `secret*P + w0*blind`: `X` with `M`, `Y` with `N` (RFC 9383, Section 3.3).
    fn share(share_secret: &Scalar<S>, w0: &Scalar<S>, blind: &Point<S>, out: &mut [u8]) -> Result<(), CryptoError> {
        let own = Self::times(&Point::<S>::generator(), share_secret);
        let blinding = Self::times(blind, w0);
        Self::write_point(&Add::add(*own, *blinding), CryptoError::NotAKey, out)
    }

    /// `w0s || w1s` reduced: `w0` and `w1` (format 8.6, Registration).
    fn stretch(code: &[u8], salt: &[u8], iterations: NonZeroU32) -> Result<[Zeroizing<Scalar<S>>; 2], CryptoError> {
        check_length(code, CODE_DIGITS)?;
        let mut password = secret::<PASSWORD_INPUT>();
        let (code_part, _identities) = password.split_at_mut(LENGTH_BYTES.saturating_add(CODE_DIGITS));
        let (length, digits) = code_part.split_at_mut(LENGTH_BYTES);
        length.copy_from_slice(&length_prefix(code)?);
        digits.copy_from_slice(code);
        let mut stretched = secret::<MAX_STRETCHED>();
        let both = Self::WIDE.saturating_mul(HALVES);
        let stretched = stretched.get_mut(..both).ok_or(CryptoError::Length)?;
        pbkdf2::<S::Mac>(&*password, salt, iterations, stretched)?;
        let (w0s, w1s) = stretched.split_at(Self::WIDE);
        Ok([Self::reduce(w0s)?, Self::reduce(w1s)?])
    }

    /// Writes `scalar` big-endian.
    fn write_scalar(scalar: &Scalar<S>, out: &mut [u8]) -> Result<(), CryptoError> {
        check_length(out, S::SCALAR)?;
        let bytes: Zeroizing<Bytes<S>> = Zeroizing::new((*scalar).into());
        out.copy_from_slice(&bytes);
        Ok(())
    }

    /// `K_main = Hash(TT)` (RFC 9383, Sections 3.3 and 3.4) into `k_main`.
    fn hash_transcript(
        transcript: &ShortCodeTranscript<'_>,
        share_v: &[u8],
        secrets: &SecretElements<'_, S>,
        k_main: &mut [u8],
    ) -> Result<(), CryptoError> {
        let mut hash = S::Hash::new();
        for part in
            [transcript.context, transcript.host, transcript.new_device, S::M, S::N, transcript.share_p, share_v]
        {
            add_part(&mut hash, part)?;
        }
        let mut element = secret::<MAX_POINT>();
        let element = element.get_mut(..S::POINT).ok_or(CryptoError::Length)?;
        for point in secrets.common {
            Self::write_point(point, CryptoError::Encoding, element)?;
            add_part(&mut hash, element)?;
        }
        add_part(&mut hash, secrets.w0)?;
        k_main.copy_from_slice(&Zeroizing::new(hash.finalize()));
        Ok(())
    }

    /// The key schedule and both tags (RFC 9383, Section 3.4).
    fn keys(
        transcript: &ShortCodeTranscript<'_>,
        share_v: &[u8],
        secrets: &SecretElements<'_, S>,
    ) -> Result<ShortCodeKeys, CryptoError> {
        let mut keys = ShortCodeKeys::new(S::HASH);
        let mut k_main = secret::<MAX_SHORT_CODE_TAG>();
        let k_main = k_main.get_mut(..S::HASH).ok_or(CryptoError::Length)?;
        Self::hash_transcript(transcript, share_v, secrets, k_main)?;
        let mut prk = secret::<MAX_SHORT_CODE_TAG>();
        let prk = prk.get_mut(..S::HASH).ok_or(CryptoError::Length)?;
        hkdf_extract::<S::Mac>(&[], &[k_main], prk)?;
        let mut confirmation = secret::<MAX_CONFIRMATION_KEYS>();
        let both = S::HASH.saturating_mul(HALVES);
        let confirmation = confirmation.get_mut(..both).ok_or(CryptoError::Length)?;
        hkdf_expand::<S::Mac>(prk, &[CONFIRMATION_KEYS], confirmation)?;
        let (k_confirm_p, k_confirm_v) = confirmation.split_at(S::HASH);
        let shared_key = keys.shared_key.get_mut(..S::HASH).ok_or(CryptoError::Length)?;
        hkdf_expand::<S::Mac>(prk, &[SHARED_KEY], shared_key)?;
        let host_tag = keys.host_tag.get_mut(..S::HASH).ok_or(CryptoError::Length)?;
        hmac_into::<S::Mac>(k_confirm_p, &[share_v], host_tag)?;
        let new_device_tag = keys.new_device_tag.get_mut(..S::HASH).ok_or(CryptoError::Length)?;
        hmac_into::<S::Mac>(k_confirm_v, &[transcript.share_p], new_device_tag)?;
        Ok(keys)
    }
}

/// The halves of `w0s || w1s`, of `K_confirmP || K_confirmV` and of the bits of a scalar.
const HALVES: usize = 2;

impl<S: Spake2PlusSuite> ShortCodeCrypto for Spake2Plus<S> {
    fn lengths(&self) -> ShortCodeLengths {
        ShortCodeLengths {
            registration: S::SCALAR.saturating_add(S::POINT),
            code_keys: S::SCALAR.saturating_mul(HALVES),
            share_secret: Self::WIDE,
        }
    }

    fn register(
        &self,
        code: &[u8],
        salt: &[u8],
        iterations: NonZeroU32,
        registration: &mut [u8],
    ) -> Result<(), CryptoError> {
        let (w0_out, l_out) = registration.split_at_mut_checked(S::SCALAR).ok_or(CryptoError::Length)?;
        check_length(l_out, S::POINT)?;
        let [w0, w1] = Self::stretch(code, salt, iterations)?;
        Self::write_scalar(&w0, w0_out)?;
        Self::write_point(&Self::times(&Point::<S>::generator(), &w1), CryptoError::NotAKey, l_out)
    }

    fn check_registration(&self, registration: &[u8]) -> Result<(), CryptoError> {
        let (w0_bytes, l_bytes) = registration.split_at_checked(S::SCALAR).ok_or(CryptoError::Length)?;
        let _l_point = Zeroizing::new(Self::read_point(l_bytes)?);
        // A scalar that is not below the order is written otherwise than it was read.
        let mut reduced = Zeroizing::new(Bytes::<S>::default());
        Self::write_scalar(&*Zeroizing::new(Self::scalar_of(w0_bytes)?), &mut reduced)?;
        if equal_in_constant_time(&reduced, w0_bytes) { Ok(()) } else { Err(CryptoError::Encoding) }
    }

    fn code_keys(
        &self,
        code: &[u8],
        salt: &[u8],
        iterations: NonZeroU32,
        code_keys: &mut [u8],
    ) -> Result<(), CryptoError> {
        let (w0_out, w1_out) = code_keys.split_at_mut_checked(S::SCALAR).ok_or(CryptoError::Length)?;
        check_length(w1_out, S::SCALAR)?;
        let [w0, w1] = Self::stretch(code, salt, iterations)?;
        Self::write_scalar(&w0, w0_out)?;
        Self::write_scalar(&w1, w1_out)
    }

    fn host_share(&self, code_keys: &[u8], share_secret: &[u8], share_p: &mut [u8]) -> Result<(), CryptoError> {
        let (w0, w1) = code_keys.split_at_checked(S::SCALAR).ok_or(CryptoError::Length)?;
        check_length(w1, S::SCALAR)?;
        let (x, w0) = (Self::reduce(share_secret)?, Zeroizing::new(Self::scalar_of(w0)?));
        Self::share(&x, &w0, &Self::read_point(S::M)?, share_p)
    }

    fn new_device_keys(
        &self,
        registration: &[u8],
        share_secret: &[u8],
        transcript: &ShortCodeTranscript<'_>,
        share_v: &mut [u8],
    ) -> Result<ShortCodeKeys, CryptoError> {
        let (w0_bytes, l_bytes) = registration.split_at_checked(S::SCALAR).ok_or(CryptoError::Length)?;
        let x_point = Self::read_point(transcript.share_p)?;
        let l_point = Zeroizing::new(Self::read_point(l_bytes)?);
        let (y, w0) = (Self::reduce(share_secret)?, Zeroizing::new(Self::scalar_of(w0_bytes)?));
        Self::share(&y, &w0, &Self::read_point(S::N)?, share_v)?;
        // `Z = h*y*(X - w0*M)` and `V = h*y*L` with `h = 1`.
        let unblinded = Self::unblind(&x_point, S::M, &w0)?;
        let (z, v) = (Self::times(&unblinded, &y), Self::times(&l_point, &y));
        Self::keys(transcript, share_v, &SecretElements { common: [&z, &v], w0: w0_bytes })
    }

    fn host_keys(
        &self,
        code_keys: &[u8],
        share_secret: &[u8],
        transcript: &ShortCodeTranscript<'_>,
        share_v: &[u8],
    ) -> Result<ShortCodeKeys, CryptoError> {
        let (w0_bytes, w1_bytes) = code_keys.split_at_checked(S::SCALAR).ok_or(CryptoError::Length)?;
        check_length(w1_bytes, S::SCALAR)?;
        let y_point = Self::read_point(share_v)?;
        let (w0, w1) = (Zeroizing::new(Self::scalar_of(w0_bytes)?), Zeroizing::new(Self::scalar_of(w1_bytes)?));
        let x = Self::reduce(share_secret)?;
        // `Z = h*x*(Y - w0*N)` and `V = h*w1*(Y - w0*N)` with `h = 1`.
        let unblinded = Self::unblind(&y_point, S::N, &w0)?;
        let (z, v) = (Self::times(&unblinded, &x), Self::times(&unblinded, &w1));
        Self::keys(transcript, share_v, &SecretElements { common: [&z, &v], w0: w0_bytes })
    }
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! SESPAKE (RFC 8133), which checks a short bootstrapping code in suite 0x0005 (format 8.6), on
//! id-tc26-gost-3410-2012-256-paramSetA with the one point `Q_1`.
//!
//! - The host is subject A, the new device subject B; both keep `Q_PW`, the host only while it has
//!   the code. `DATA_A` and `DATA_B` are empty, and `ID_ALG` is the encoded `ShortCodeContext`.
//! - The arithmetic is that of [`super::gost_curve`], with the same operations whatever the values.
//! - The curve has the cofactor 4. A share is checked to be on the curve, not in the subgroup of
//!   order `q`: Steps 12 and 17 of RFC 8133, Section 4.3, replace a point of small order and set
//!   `z = 1`, after which the side quits once it has checked the tag of the other.

use core::num::NonZeroU32;

use hmac::Hmac;
use streebog::Streebog512;
use zeroize::Zeroizing;

use super::CryptoError;
use super::gost_curve::{Curve, Point};
use super::gost256_gost512_kuznyechikmgm::DEVICE_CURVE;
use super::pbkdf2::pbkdf2;
use super::short_code::{ShortCodeCrypto, ShortCodeKeys, ShortCodeLengths, ShortCodeTranscript, secret};
use super::streebog_kuznyechik::{HASH_LENGTH, hash, hmac};

/// The SESPAKE of suite 0x0005.
pub(super) static SESPAKE: Sespake = Sespake;

/// SESPAKE on GC256A (format 8.6, Parameters).
pub(super) struct Sespake;

/// Limbs of the numbers of the curve.
const LIMBS: usize = crypto_bigint::U256::LIMBS;
type Gc256a = Curve<LIMBS>;

/// Bytes of a scalar and of BYTES of a point (RFC 8133, Section 3).
const SCALAR: usize = Gc256a::BYTES;
const POINT: usize = Gc256a::POINT_BYTES;
/// Bytes that `alpha` and `beta` are reduced from: twice those of a scalar.
const SHARE_SECRET: usize = POINT;
/// Bytes of `salt`, from 1 to `2^128 - 1` (RFC 8133, Section 4.1; format 8.6).
const SALT: usize = 16;
/// The decimal digits of a code checked with SESPAKE (format 8.6).
const CODE_DIGITS: usize = 11;

/// `ind`: the number of the only point `Q_1` as a single byte (format 8.6, Transcript).
const POINT_INDEX: [u8; 1] = [0x01];
/// `Q_1` (RFC 8133, Appendix A.1.6), as BYTES of a point: x, then y, each little-endian.
const Q_1: [u8; POINT] = [
    0x0E, 0x35, 0x63, 0x03, 0x32, 0x29, 0x28, 0xE3, 0xFA, 0x5E, 0xEF, 0xA4, 0xB2, 0x9E, 0x36, 0x66, 0x5B, 0xF9, 0x52,
    0x33, 0xAD, 0x4F, 0x16, 0x92, 0x57, 0xB1, 0x0A, 0xA4, 0x93, 0xDF, 0x1A, 0xB5, 0x18, 0xBE, 0x22, 0xD8, 0x50, 0x66,
    0x04, 0x91, 0xE4, 0xBB, 0xD2, 0x8B, 0x6D, 0xBB, 0xB0, 0xE8, 0xB7, 0xAF, 0x96, 0x9C, 0x24, 0x5D, 0x95, 0xF5, 0x12,
    0x36, 0x59, 0x08, 0xCC, 0x58, 0xA3, 0x74,
];

/// The first byte of what `MAC_A` and `MAC_B` are taken over (RFC 8133, Section 4.3, Steps 20
/// and 26).
const MAC_A_PREFIX: [u8; 1] = [0x01];
const MAC_B_PREFIX: [u8; 1] = [0x02];

/// `len(slice) == expected`.
const fn check_length(slice: &[u8], expected: usize) -> Result<(), CryptoError> {
    if slice.len() == expected { Ok(()) } else { Err(CryptoError::Length) }
}

/// `F(PW, salt, n)`: 256 bits of PBKDF2 with `HMAC_GOSTR3411_2012_512` (RFC 8133, Section 3 and
/// Appendix A.2; RFC 7836, Section 4.1.1).
fn stretch(code: &[u8], salt: &[u8], iterations: NonZeroU32) -> Result<Zeroizing<[u8; SCALAR]>, CryptoError> {
    let mut stretched = secret::<SCALAR>();
    pbkdf2::<Hmac<Streebog512>>(code, salt, iterations, &mut *stretched)?;
    Ok(stretched)
}

/// Writes `Q_PW = int(F(PW, salt, n))*Q_1` (RFC 8133, Section 4.1).
fn write_q_pw(stretched: &[u8; SCALAR], out: &mut [u8]) -> Result<(), CryptoError> {
    let curve = &DEVICE_CURVE;
    let scalar = curve.reduce_scalar(stretched, &[0; SCALAR])?;
    let q_pw = Zeroizing::new(curve.multiply(&curve.decode(&Q_1)?, &scalar));
    write_share(&q_pw, out)
}

/// `alpha` or `beta` from the random bytes of a side.
fn share_scalar(share_secret: &[u8]) -> Result<Zeroizing<crypto_bigint::Uint<LIMBS>>, CryptoError> {
    check_length(share_secret, SHARE_SECRET)?;
    let (low, high) = share_secret.split_at(SCALAR);
    let scalar = DEVICE_CURVE.reduce_scalar(low, high)?;
    // The range begins at 1 (RFC 8133, Section 4.3, Steps 8 and 11).
    if scalar.is_nonzero().to_bool() { Ok(scalar) } else { Err(CryptoError::NotAKey) }
}

/// Writes a point this side made; the point at infinity has no encoding, and the side draws again.
fn write_share(point: &Point<LIMBS>, out: &mut [u8]) -> Result<(), CryptoError> {
    Gc256a::encode(point, out).map_err(|error| match error {
        CryptoError::Encoding => CryptoError::NotAKey,
        other => other,
    })
}

/// `K` of one side, from `unblinded`, the share of the other without `Q_PW`, and `own`, `alpha` or
/// `beta` of this side (RFC 8133, Section 4.3, Steps 12 and 13, 17 and 18). Gives `z`.
fn derive_key(unblinded: &Point<LIMBS>, own: &crypto_bigint::Uint<LIMBS>, key: &mut [u8]) -> Result<bool, CryptoError> {
    let curve = &DEVICE_CURVE;
    let cleared = Zeroizing::new(curve.clear_cofactor(unblinded));
    let small_order = curve.is_infinity(&cleared);
    let own_point = Zeroizing::new(curve.multiply(curve.base(), own));
    let taken = Zeroizing::new(unblinded.select(&own_point, small_order));
    let shared = Zeroizing::new(curve.multiply(&taken, &curve.times_cofactor(own)));
    let mut source = secret::<POINT>();
    Gc256a::encode(&shared, &mut *source)?;
    hash(&[&*source], key)?;
    Ok(small_order.to_bool())
}

/// Both tags over the transcript (RFC 8133, Section 4.3, Steps 20 and 26).
fn write_tags(
    transcript: &ShortCodeTranscript<'_>,
    u_2: &[u8],
    key: &[u8],
    mac_a: &mut [u8],
    mac_b: &mut [u8],
) -> Result<(), CryptoError> {
    let sides = [(MAC_A_PREFIX, transcript.host, mac_a), (MAC_B_PREFIX, transcript.new_device, mac_b)];
    for (prefix, identity, out) in sides {
        let input: [&[u8]; 7] =
            [&prefix, identity, &POINT_INDEX, transcript.salt, transcript.share_p, u_2, transcript.context];
        hmac(key, &input, out)?;
    }
    Ok(())
}

/// The keys of one side.
fn keys(
    transcript: &ShortCodeTranscript<'_>,
    u_2: &[u8],
    unblinded: &Point<LIMBS>,
    own: &crypto_bigint::Uint<LIMBS>,
) -> Result<ShortCodeKeys, CryptoError> {
    let mut keys = ShortCodeKeys::new(HASH_LENGTH);
    let key = keys.shared_key.get_mut(..HASH_LENGTH).ok_or(CryptoError::Length)?;
    keys.quits = derive_key(unblinded, own, key)?;
    let mac_a = keys.host_tag.get_mut(..HASH_LENGTH).ok_or(CryptoError::Length)?;
    let mac_b = keys.new_device_tag.get_mut(..HASH_LENGTH).ok_or(CryptoError::Length)?;
    write_tags(transcript, u_2, key, mac_a, mac_b)?;
    Ok(keys)
}

impl ShortCodeCrypto for Sespake {
    fn lengths(&self) -> ShortCodeLengths {
        ShortCodeLengths { registration: POINT, code_keys: POINT, share_secret: SHARE_SECRET }
    }

    fn register(
        &self,
        code: &[u8],
        salt: &[u8],
        iterations: NonZeroU32,
        registration: &mut [u8],
    ) -> Result<(), CryptoError> {
        check_length(code, CODE_DIGITS)?;
        check_length(salt, SALT)?;
        write_q_pw(&*stretch(code, salt, iterations)?, registration)
    }

    fn check_registration(&self, registration: &[u8]) -> Result<(), CryptoError> {
        DEVICE_CURVE.decode(registration).map(|q_pw| drop(Zeroizing::new(q_pw)))
    }

    fn code_keys(
        &self,
        code: &[u8],
        salt: &[u8],
        iterations: NonZeroU32,
        code_keys: &mut [u8],
    ) -> Result<(), CryptoError> {
        self.register(code, salt, iterations, code_keys)
    }

    fn host_share(&self, code_keys: &[u8], share_secret: &[u8], share_p: &mut [u8]) -> Result<(), CryptoError> {
        let curve = &DEVICE_CURVE;
        let q_pw = Zeroizing::new(curve.decode(code_keys)?);
        let alpha = share_scalar(share_secret)?;
        let own = Zeroizing::new(curve.multiply(curve.base(), &alpha));
        // Step 9: u_1 = alpha*P - Q_PW.
        let negated = Zeroizing::new(Gc256a::negate(&q_pw));
        write_share(&curve.add(&own, &negated), share_p)
    }

    fn new_device_keys(
        &self,
        registration: &[u8],
        share_secret: &[u8],
        transcript: &ShortCodeTranscript<'_>,
        share_v: &mut [u8],
    ) -> Result<ShortCodeKeys, CryptoError> {
        let curve = &DEVICE_CURVE;
        check_length(transcript.salt, SALT)?;
        // Step 10: u_1 is in E.
        let u_1 = curve.decode(transcript.share_p)?;
        let q_pw = Zeroizing::new(curve.decode(registration)?);
        let beta = share_scalar(share_secret)?;
        // Steps 11 and 14: Q_B = u_1 + Q_PW, u_2 = beta*P + Q_PW.
        let q_b = Zeroizing::new(curve.add(&u_1, &q_pw));
        let own = Zeroizing::new(curve.multiply(curve.base(), &beta));
        write_share(&curve.add(&own, &q_pw), share_v)?;
        keys(transcript, share_v, &q_b, &beta)
    }

    fn host_keys(
        &self,
        code_keys: &[u8],
        share_secret: &[u8],
        transcript: &ShortCodeTranscript<'_>,
        share_v: &[u8],
    ) -> Result<ShortCodeKeys, CryptoError> {
        let curve = &DEVICE_CURVE;
        check_length(transcript.salt, SALT)?;
        // Step 15: u_2 is in E.
        let u_2 = curve.decode(share_v)?;
        let q_pw = Zeroizing::new(curve.decode(code_keys)?);
        let alpha = share_scalar(share_secret)?;
        // Step 16: Q_A = u_2 - Q_PW.
        let negated = Zeroizing::new(Gc256a::negate(&q_pw));
        let q_a = Zeroizing::new(curve.add(&u_2, &negated));
        keys(transcript, share_v, &q_a, &alpha)
    }
}

#[cfg(test)]
mod tests;

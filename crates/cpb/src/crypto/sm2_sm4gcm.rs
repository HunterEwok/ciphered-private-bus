// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Suite 0x0006: SM2 signatures with SM3 for the device and the owner, DHKEM over ECDHE on
//! curveSM2, SM4-GCM and SM3 (format 4.8; RFC 8998).
//!
//! - Public keys are uncompressed points, 0x04 followed by x and y, and a signature is r and s,
//!   each a 32-byte big-endian number (format 4.8).
//! - Every signature is over `SM3(Z_A || M)` with the identifier "1234567812345678" (RFC 8998,
//!   Section 3.2.1; GB/T 32918.2, Section 5.5). `k` of a signature is drawn from the generator of
//!   the core, as SM2 asks (GB/T 32918.2, Section 6.1, step A3): twice the bytes of a scalar,
//!   reduced modulo `n`. Verification is that of the `sm2` crate.
//! - DHKEM is that of RFC 9180, Section 4.1, with `DH(skX, pkY)` the 32-byte x coordinate of
//!   `skX · pkY`, and `DeriveKeyPair` that of RFC 9180, Section 7.1.3, as for P-256: the
//!   candidate is big-endian and its first byte is masked with 0xFF, since `n` has 256 bits.

use core::ops::Mul;

use sm2::dsa::signature::MultipartVerifier;
use sm2::dsa::{Signature, VerifyingKey};
#[cfg(any(test, feature = "key-in-library"))]
use sm2::elliptic_curve::Curve;
use sm2::elliptic_curve::Group;
#[cfg(any(test, feature = "key-in-library"))]
use sm2::elliptic_curve::bigint::{NonZero, Reduce};
use sm2::elliptic_curve::point::AffineCoordinates;
use sm2::elliptic_curve::sec1::ToSec1Point;
use sm2::{FieldBytes, NonZeroScalar, ProjectivePoint, PublicKey};
#[cfg(any(test, feature = "key-in-library"))]
use sm2::{Scalar, Sm2, U256};
use zeroize::{Zeroize, Zeroizing};

#[cfg(any(test, feature = "key-in-library"))]
use super::LibrarySigner;
use super::aead_stream::AeadStream;
use super::dhkem::{kem_suite_id, labeled_expand, labeled_extract};
use super::short_code::ShortCodeCrypto;
#[cfg(any(test, feature = "key-in-library"))]
use super::sm3_sm4gcm::sm3;
use super::sm3_sm4gcm::{self as common, HASH_LENGTH};
use super::{CryptoError, Feed, PrivateLengths, SignatureLengths, Signer, SuiteCrypto, check_signed_parts};
use crate::codec::CipherSuite;

/// The provider of suite 0x0006.
pub(super) static SUITE: Sm2Sm4GcmSm3 = Sm2Sm4GcmSm3;

/// Suite 0x0006 (format 4.8).
pub(super) struct Sm2Sm4GcmSm3;

const THIS_SUITE: CipherSuite = CipherSuite::Sm2Sm4GcmSm3;
/// `kem_id` of the key encapsulation: the number of the suite, since HPKE assigns none to its
/// algorithms (format 4.8).
const KEM_ID: u16 = 0x0006;
/// Bytes of a scalar (`Nsk`, `Ndh`) and of an uncompressed point (`Npk`, `Nenc`).
const SCALAR_LENGTH: usize = 32;
const POINT_LENGTH: usize = 65;
/// The first byte of an uncompressed point (SEC 1, Section 2.3.3).
const UNCOMPRESSED_POINT: u8 = 0x04;
/// Bytes of a signature, r and s.
const SIGNATURE_LENGTH: usize = 64;
/// Bytes of the randomness of one signature: twice those of a scalar, reduced modulo `n`.
const SIGNATURE_RANDOMNESS: usize = 2 * SCALAR_LENGTH;
/// The last counter of `DeriveKeyPair` (RFC 9180, Section 7.1.3).
const LAST_CANDIDATE: u8 = 255;
/// `bitmask` of `DeriveKeyPair` for curveSM2, whose `n` has 256 bits.
const CANDIDATE_BITMASK: u8 = 0xFF;

/// The SM2 identifier of every signature (RFC 8998, Section 3.2.1; format 4.8).
pub(super) const DISTINGUISHING_IDENTIFIER: &str = "1234567812345678";
/// Bits in a byte, for `ENTL`, the length of the identifier in bits.
#[cfg(any(test, feature = "key-in-library"))]
const BITS_PER_BYTE: usize = 8;

/// `a`, `b` and the base point of curveSM2 (GB/T 32918.5, Section 4; RFC 8998, Section 3.2.1),
/// big-endian, as `Z_A` takes them.
#[cfg(any(test, feature = "key-in-library"))]
const CURVE_A: [u8; SCALAR_LENGTH] = [
    0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFC,
];
#[cfg(any(test, feature = "key-in-library"))]
const CURVE_B: [u8; SCALAR_LENGTH] = [
    0x28, 0xE9, 0xFA, 0x9E, 0x9D, 0x9F, 0x5E, 0x34, 0x4D, 0x5A, 0x9E, 0x4B, 0xCF, 0x65, 0x09, 0xA7, 0xF3, 0x97, 0x89,
    0xF5, 0x15, 0xAB, 0x8F, 0x92, 0xDD, 0xBC, 0xBD, 0x41, 0x4D, 0x94, 0x0E, 0x93,
];

/// The public key of an uncompressed point; the identity and every other encoding are refused.
fn public_key(bytes: &[u8]) -> Result<PublicKey, CryptoError> {
    if bytes.len() != POINT_LENGTH {
        return Err(CryptoError::Length);
    }
    if bytes.first() != Some(&UNCOMPRESSED_POINT) {
        return Err(CryptoError::Encoding);
    }
    PublicKey::from_sec1_bytes(bytes).map_err(|_| CryptoError::Encoding)
}

/// The scalar of a private key: 32 bytes, big-endian, from 1 to n - 1.
fn private_scalar(bytes: &[u8]) -> Result<Zeroizing<NonZeroScalar>, CryptoError> {
    if bytes.len() != SCALAR_LENGTH {
        return Err(CryptoError::Length);
    }
    let mut repr = Zeroizing::new(FieldBytes::default());
    repr.copy_from_slice(bytes);
    NonZeroScalar::from_repr(*repr).into_option().map(Zeroizing::new).ok_or(CryptoError::NotAKey)
}

/// The scalar of a private signing key: as [`private_scalar`], and below n - 1, since signing
/// inverts `1 + d` (GB/T 32918.1, Section 6.1: d in [1, n - 2]).
#[cfg(any(test, feature = "key-in-library"))]
fn signing_scalar(bytes: &[u8]) -> Result<Zeroizing<NonZeroScalar>, CryptoError> {
    let scalar = private_scalar(bytes)?;
    if bool::from(Scalar::ONE.add(&scalar).is_zero()) {
        return Err(CryptoError::NotAKey);
    }
    Ok(scalar)
}

/// Writes the uncompressed point of `public` into `out`.
fn write_point(public: &PublicKey, out: &mut [u8]) -> Result<(), CryptoError> {
    super::write_exact(out, public.to_sec1_point(false).as_bytes())
}

/// `Z_A = SM3(ENTL || ID || a || b || x_G || y_G || x_A || y_A)` (GB/T 32918.2, Section 5.5),
/// every value of the curve given big-endian and `ENTL` the bit length of `identifier` in two
/// bytes.
#[cfg(any(test, feature = "key-in-library"))]
pub(super) fn identity_hash(
    identifier: &[u8],
    curve: [&[u8]; 4],
    public_x: &[u8],
    public_y: &[u8],
) -> Result<[u8; HASH_LENGTH], CryptoError> {
    let bits = identifier.len().checked_mul(BITS_PER_BYTE).ok_or(CryptoError::Length)?;
    let entl = u16::try_from(bits).map_err(|_| CryptoError::Length)?.to_be_bytes();
    let [a, b, base_x, base_y] = curve;
    Ok(sm3(&[&entl, identifier, a, b, base_x, base_y, public_x, public_y]))
}

/// `e = SM3(Z_A || M)` for the uncompressed point `public` of curveSM2.
#[cfg(any(test, feature = "key-in-library"))]
fn message_digest(public: &PublicKey, message: &[&[u8]]) -> Result<FieldBytes, CryptoError> {
    let point = public.to_sec1_point(false);
    let (x, y) = (point.x().ok_or(CryptoError::Encoding)?, point.y().ok_or(CryptoError::Encoding)?);
    let base = ProjectivePoint::GENERATOR.to_affine();
    let base = PublicKey::from_affine(base).map_err(|_| CryptoError::Encoding)?.to_sec1_point(false);
    let (base_x, base_y) = (base.x().ok_or(CryptoError::Encoding)?, base.y().ok_or(CryptoError::Encoding)?);
    let z = identity_hash(DISTINGUISHING_IDENTIFIER.as_bytes(), [&CURVE_A, &CURVE_B, base_x, base_y], x, y)?;
    let mut parts: [&[u8]; super::MAX_SIGNED_PARTS + 1] = [&[]; super::MAX_SIGNED_PARTS + 1];
    let (first, rest) = parts.split_first_mut().ok_or(CryptoError::Length)?;
    *first = &z;
    for (slot, part) in rest.iter_mut().zip(message) {
        *slot = part;
    }
    let used = message.len().checked_add(1).ok_or(CryptoError::Length)?;
    Ok(sm3(parts.get(..used).ok_or(CryptoError::Length)?).into())
}

/// The SM2 signature of GB/T 32918.2, Section 6.1, steps A2 to A7, with `k` from `randomness`.
#[cfg(any(test, feature = "key-in-library"))]
fn sign_digest(
    private: &NonZeroScalar,
    digest: &FieldBytes,
    randomness: &[u8],
    signature: &mut [u8],
) -> Result<(), CryptoError> {
    if randomness.len() != SIGNATURE_RANDOMNESS || signature.len() != SIGNATURE_LENGTH {
        return Err(CryptoError::Length);
    }
    let order = NonZero::new(Sm2::ORDER.get()).into_option().ok_or(CryptoError::Sign)?;
    // The randomness is one big-endian number of 512 bits: its first half is the upper one.
    let (first, second) = randomness.split_at(SCALAR_LENGTH);
    let (upper, lower) = (Zeroizing::new(U256::from_be_slice(first)), Zeroizing::new(U256::from_be_slice(second)));
    let k = Zeroizing::new(<Scalar as Reduce<U256>>::reduce(&U256::rem_wide((*lower, *upper), &order)));
    if bool::from(k.is_zero()) {
        return Err(CryptoError::Sign);
    }
    let e = <Scalar as Reduce<FieldBytes>>::reduce(digest);
    let point = <ProjectivePoint as Group>::mul_by_generator(&k).to_affine();
    let r = e.add(&<Scalar as Reduce<FieldBytes>>::reduce(&point.x()));
    if bool::from(r.is_zero() | r.add(&k).is_zero()) {
        return Err(CryptoError::Sign);
    }
    // Each value below gives the private key from public ones: erased when dropped.
    let inverse = Zeroizing::new(Option::<Scalar>::from(Scalar::ONE.add(private).invert()).ok_or(CryptoError::Sign)?);
    let product = Zeroizing::new(r.multiply(private));
    let difference = Zeroizing::new(k.sub(&product));
    let s = inverse.multiply(&difference);
    let value = Signature::from_scalars(r, s).map_err(|_| CryptoError::Sign)?;
    signature.copy_from_slice(&value.to_bytes());
    Ok(())
}

impl Sm2Sm4GcmSm3 {
    /// `ExtractAndExpand(dh, kem_context)` (RFC 9180, Section 4.1).
    fn extract_and_expand(&self, dh: &[u8], enc: &[u8], public: &[u8], shared: &mut [u8]) -> Result<(), CryptoError> {
        if shared.len() != HASH_LENGTH {
            return Err(CryptoError::Length);
        }
        let suite_id = kem_suite_id(KEM_ID);
        let mut prk = Zeroizing::new([0; HASH_LENGTH]);
        labeled_extract(self, &suite_id, b"eae_prk", dh, &mut *prk)?;
        labeled_expand(self, &suite_id, &*prk, b"shared_secret", [enc, public], shared)
    }
}

/// `DH(skX, pkY)`: the x coordinate of `skX · pkY`.
fn diffie_hellman(private: &[u8], public: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
    let scalar = private_scalar(private).map_err(|_| CryptoError::Encoding)?;
    // The shared point is secret: erased when dropped, as its affine form and its x coordinate.
    let point = Zeroizing::new(Mul::mul(ProjectivePoint::from(*public_key(public)?.as_affine()), &**scalar));
    if bool::from(point.is_identity()) {
        return Err(CryptoError::Encoding);
    }
    let affine = Zeroizing::new(point.to_affine());
    let x = Zeroizing::new(affine.x());
    super::write_exact(out, &x)
}

/// The key pair of the private key in `candidate`, the same for both signers.
#[cfg(any(test, feature = "key-in-library"))]
fn make_key_pair(candidate: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
    if private.len() != SCALAR_LENGTH {
        return Err(CryptoError::Length);
    }
    let scalar = signing_scalar(candidate)?;
    write_point(&PublicKey::from_secret_scalar(&scalar), public)?;
    private.copy_from_slice(candidate);
    Ok(())
}

/// `Sign`, the same for both signers.
#[cfg(any(test, feature = "key-in-library"))]
fn sign(private: &[u8], message: &[&[u8]], randomness: &[u8], signature: &mut [u8]) -> Result<(), CryptoError> {
    check_signed_parts(message)?;
    let scalar = signing_scalar(private).map_err(|error| match error {
        CryptoError::NotAKey => CryptoError::Encoding,
        other => other,
    })?;
    let digest = message_digest(&PublicKey::from_secret_scalar(&scalar), message)?;
    sign_digest(&scalar, &digest, randomness, signature)
}

impl SuiteCrypto for Sm2Sm4GcmSm3 {
    fn suite(&self) -> CipherSuite {
        THIS_SUITE
    }

    fn private_lengths(&self) -> PrivateLengths {
        let signature =
            SignatureLengths { private_key: SCALAR_LENGTH, candidate: SCALAR_LENGTH, randomness: SIGNATURE_RANDOMNESS };
        PrivateLengths {
            device: signature,
            owner: signature,
            kem_private_key: SCALAR_LENGTH,
            kem_seed: SCALAR_LENGTH,
            kem_encapsulation_randomness: SCALAR_LENGTH,
        }
    }

    fn hash(&self, parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        common::hash(parts, out)
    }

    fn hash_fed(&self, feed: Feed<'_>, out: &mut [u8]) -> Result<(), CryptoError> {
        common::hash_fed(feed, out)
    }

    fn hmac(&self, key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        common::hmac(key, parts, out)
    }

    fn hmac_fed(&self, key: &[u8], feed: Feed<'_>, out: &mut [u8]) -> Result<(), CryptoError> {
        common::hmac_fed(key, feed, out)
    }

    fn hkdf_extract(&self, salt: &[u8], ikm: &[&[u8]], prk: &mut [u8]) -> Result<(), CryptoError> {
        common::hkdf_extract(salt, ikm, prk)
    }

    fn hkdf_expand(&self, prk: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        common::hkdf_expand(prk, info, out)
    }

    fn aead_seal(&self, key: &[u8], nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError> {
        common::aead_seal(key, nonce, aad, buffer)
    }

    fn aead_open(&self, key: &[u8], nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError> {
        common::aead_open(key, nonce, aad, buffer)
    }

    fn aead_stream(&self, key: &[u8], nonce: &[u8], aad: &[u8]) -> Result<AeadStream, CryptoError> {
        common::aead_stream(key, nonce, aad)
    }

    fn kem_derive_key_pair(&self, ikm: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
        if ikm.len() < SCALAR_LENGTH || private.len() != SCALAR_LENGTH || public.len() != POINT_LENGTH {
            return Err(CryptoError::Length);
        }
        let suite_id = kem_suite_id(KEM_ID);
        let mut prk = Zeroizing::new([0; HASH_LENGTH]);
        let found = labeled_extract(self, &suite_id, b"dkp_prk", ikm, &mut *prk).and_then(|()| {
            for counter in 0..=LAST_CANDIDATE {
                labeled_expand(self, &suite_id, &*prk, b"candidate", [&[counter], &[]], private)?;
                if let Some(byte) = private.first_mut() {
                    *byte &= CANDIDATE_BITMASK;
                }
                if let Ok(scalar) = private_scalar(private) {
                    return write_point(&PublicKey::from_secret_scalar(&scalar), public);
                }
            }
            Err(CryptoError::NotAKey)
        });
        // A key pair that could not be made leaves no candidate behind.
        if found.is_err() {
            private.zeroize();
        }
        found
    }

    fn kem_encap(
        &self,
        public: &[u8],
        randomness: &[u8],
        shared: &mut [u8],
        enc: &mut [u8],
    ) -> Result<(), CryptoError> {
        public_key(public)?;
        let mut ephemeral = Zeroizing::new([0; SCALAR_LENGTH]);
        let mut dh = Zeroizing::new([0; SCALAR_LENGTH]);
        // The randomness is the input keying material of the ephemeral key pair (RFC 9180,
        // Section 4.1), at least Nsk bytes as `DeriveKeyPair` asks.
        self.kem_derive_key_pair(randomness, &mut *ephemeral, enc)?;
        diffie_hellman(&*ephemeral, public, &mut *dh)?;
        self.extract_and_expand(&*dh, enc, public, shared)
    }

    fn kem_decap(&self, enc: &[u8], private: &[u8], public: &[u8], shared: &mut [u8]) -> Result<(), CryptoError> {
        if enc.len() != POINT_LENGTH || private.len() != SCALAR_LENGTH || public.len() != POINT_LENGTH {
            return Err(CryptoError::Length);
        }
        let mut dh = Zeroizing::new([0; SCALAR_LENGTH]);
        diffie_hellman(private, enc, &mut *dh).map_err(|_| CryptoError::Decap)?;
        self.extract_and_expand(&*dh, enc, public, shared)
    }

    #[cfg(any(test, feature = "key-in-library"))]
    fn library_signer(&self) -> &'static dyn LibrarySigner {
        &SUITE
    }

    fn verify(&self, _signer: Signer, public: &[u8], message: &[&[u8]], signature: &[u8]) -> Result<(), CryptoError> {
        check_signed_parts(message)?;
        let key =
            VerifyingKey::new(DISTINGUISHING_IDENTIFIER, public_key(public)?).map_err(|_| CryptoError::Encoding)?;
        if signature.len() != SIGNATURE_LENGTH {
            return Err(CryptoError::Encoding);
        }
        let value = Signature::from_slice(signature).map_err(|_| CryptoError::Encoding)?;
        key.multipart_verify(message, &value).map_err(|_| CryptoError::Verify)
    }

    fn short_code(&self) -> Option<&'static dyn ShortCodeCrypto> {
        None
    }
}

#[cfg(any(test, feature = "key-in-library"))]
impl LibrarySigner for Sm2Sm4GcmSm3 {
    fn device_key_pair(&self, candidate: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
        make_key_pair(candidate, private, public)
    }

    fn owner_key_pair(&self, candidate: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
        make_key_pair(candidate, private, public)
    }

    fn sign_as_device(
        &self,
        private: &[u8],
        message: &[&[u8]],
        randomness: &[u8],
        signature: &mut [u8],
    ) -> Result<(), CryptoError> {
        sign(private, message, randomness, signature)
    }

    fn sign_as_owner(
        &self,
        private: &[u8],
        message: &[&[u8]],
        randomness: &[u8],
        signature: &mut [u8],
    ) -> Result<(), CryptoError> {
        sign(private, message, randomness, signature)
    }
}

/// The edges of the SM2 signature of this module, checked by the verifier of the `sm2` crate.
#[cfg(test)]
mod tests;

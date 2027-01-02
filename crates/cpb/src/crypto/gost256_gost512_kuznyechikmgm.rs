// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Suite 0x0005: GOST R 34.10-2012 with a 256-bit key on id-tc26-gost-3410-2012-256-paramSetA
//! (device) and with a 512-bit key on id-tc26-gost-3410-12-512-paramSetA (owner), DHKEM over the
//! ECDHE of RFC 9367 on GC256A, Kuznyechik in MGM with the keys of TLSTREE, and GOST R 34.11-2012
//! with a 256-bit output (format 4.7).
//!
//! - The device signs with the 256-bit hash (scheme `gostr34102012_256a`), the owner with the
//!   512-bit hash (scheme `gostr34102012_512a`) (RFC 9367, Section 5.1).
//! - `k` of a signature is drawn from the generator of the core, as GOST R 34.10-2012 asks
//!   (RFC 7091, Section 6.1, step 3): twice the bytes of a scalar, reduced modulo `q`.
//! - DHKEM is that of RFC 9180, Section 4.1, with `DH(skX, pkY)` the x coordinate, little-endian,
//!   of `(h · skX) · pkY` (RFC 9367, Section 6.1.1), and `DeriveKeyPair` that of RFC 9180,
//!   Section 7.1.3, with the candidate read little-endian, as private keys are written, and its
//!   most significant byte, the last, masked to the bit length of `q`.

use crypto_bigint::{U256, U512, Uint};
use streebog::{Digest, Streebog256, Streebog512};
use zeroize::{Zeroize, Zeroizing};

#[cfg(any(test, feature = "key-in-library"))]
use super::LibrarySigner;
use super::aead_stream::AeadStream;
use super::dhkem::{kem_suite_id, labeled_expand, labeled_extract};
use super::gost_curve::{Curve, CurveValues};
use super::short_code::ShortCodeCrypto;
use super::streebog_kuznyechik::{self as common, HASH_LENGTH};
use super::{CryptoError, Feed, PrivateLengths, SignatureLengths, Signer, SuiteCrypto, check_signed_parts};
use crate::codec::CipherSuite;

/// The provider of suite 0x0005.
pub(super) static SUITE: Gost256Gost512KuznyechikMgm = Gost256Gost512KuznyechikMgm;

/// Suite 0x0005 (format 4.7).
pub(super) struct Gost256Gost512KuznyechikMgm;

const THIS_SUITE: CipherSuite = CipherSuite::Gost256Gost512KuznyechikMgmStreebog256;
/// `kem_id` of the key encapsulation: the number of the suite, since HPKE assigns none to its
/// algorithms (format 4.7).
const KEM_ID: u16 = 0x0005;

/// Limbs of the numbers of a 256-bit and of a 512-bit curve.
const LIMBS_256: usize = U256::LIMBS;
const LIMBS_512: usize = U512::LIMBS;

/// id-tc26-gost-3410-2012-256-paramSetA, GC256A: the curve of device keys and of the key
/// encapsulation (RFC 7836, Appendix A.2), cofactor 4.
pub(super) const GC256A: CurveValues<'static> = CurveValues {
    p: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97",
    a: "C2173F1513981673AF4892C23035A27CE25E2013BF95AA33B22C656F277E7335",
    b: "295F9BAE7428ED9CCC20E7C359A9D41A22FCCD9108E17BF7BA9337A6F8AE9513",
    q: "400000000000000000000000000000000FD8CDDFC87B6635C115AF556C360C67",
    x: "91E38443A5E82C0D880923425712B2BB658B9196932E02C78B2582FE742DAA28",
    y: "32879423AB1A0375895786C4BB46E9565FDE0B5344766740AF268ADB32322E5C",
    cofactor_doublings: 2,
};

/// id-tc26-gost-3410-12-512-paramSetA, GC512A: the curve of owner keys (RFC 7836,
/// Appendix A.1), cofactor 1.
pub(super) const GC512A: CurveValues<'static> = CurveValues {
    p: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
        FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFDC7",
    a: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
        FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFDC4",
    b: "E8C2505DEDFC86DDC1BD0B2B6667F1DA34B82574761CB0E879BD081CFD0B6265\
        EE3CB090F30D27614CB4574010DA90DD862EF9D4EBEE4761503190785A71C760",
    q: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
        27E69532F48D89116FF22B8D4E0560609B4B38ABFAD2B85DCACDB1411F10B275",
    x: "0000000000000000000000000000000000000000000000000000000000000000\
        0000000000000000000000000000000000000000000000000000000000000003",
    y: "7503CFE87A836AE3A61B8816E25450E6CE5E1C93ACF1ABC1778064FDCBEFA921\
        DF1626BE4FD036E93D75E6A50E3A41E98028FE5FC235F5B889A589CB5215F2A4",
    cofactor_doublings: 0,
};

pub(super) static DEVICE_CURVE: Curve<LIMBS_256> = Curve::new(&GC256A);
static OWNER_CURVE: Curve<LIMBS_512> = Curve::new(&GC512A);

/// Bytes of a GC256A scalar (`Nsk`, `Ndh`) and point (`Npk`, `Nenc`).
const SCALAR_256: usize = Curve::<LIMBS_256>::BYTES;
const POINT_256: usize = Curve::<LIMBS_256>::POINT_BYTES;
/// Bytes of a GC512A scalar and point.
const SCALAR_512: usize = Curve::<LIMBS_512>::BYTES;
const POINT_512: usize = Curve::<LIMBS_512>::POINT_BYTES;
/// Bytes of the shared secret of the key encapsulation, `Nsecret` (RFC 9180, Section 4.1):
/// `Nh` of the KDF.
const SHARED_SECRET_LENGTH: usize = HASH_LENGTH;
/// The last counter of `DeriveKeyPair` (RFC 9180, Section 7.1.3).
const LAST_CANDIDATE: u8 = 255;
/// `bitmask` of `DeriveKeyPair` for GC256A: `q` has 255 bits, so the top bit of the most
/// significant byte, the last of a little-endian candidate, is cleared.
const CANDIDATE_BITMASK: u8 = 0x7F;

/// `Hash` of `message` with GOST R 34.11-2012 of the width of the curve of `signer`.
pub(super) fn signed_digest(signer: Signer, message: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
    match signer {
        Signer::Device => write_digest::<Streebog256>(message, out),
        Signer::Owner => write_digest::<Streebog512>(message, out),
    }
}

fn write_digest<D: Digest>(message: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
    let mut digest = D::new();
    for part in message {
        digest.update(part);
    }
    super::write_exact(out, &digest.finalize())
}

/// Makes a key pair of `curve` from `candidate`.
#[cfg(any(test, feature = "key-in-library"))]
fn key_pair<const LIMBS: usize>(
    curve: &Curve<LIMBS>,
    candidate: &[u8],
    private: &mut [u8],
    public: &mut [u8],
) -> Result<(), CryptoError> {
    if private.len() != Curve::<LIMBS>::BYTES {
        return Err(CryptoError::Length);
    }
    let mut scalar = Zeroizing::new(Uint::ZERO);
    curve.private_scalar(candidate, &mut scalar)?;
    curve.public_key(&scalar, public)?;
    private.copy_from_slice(candidate);
    Ok(())
}

/// `Sign` on `curve` with the hash of `signer`.
#[cfg(any(test, feature = "key-in-library"))]
fn sign_on<const LIMBS: usize>(
    curve: &Curve<LIMBS>,
    signer: Signer,
    private: &[u8],
    message: &[&[u8]],
    randomness: &[u8],
    signature: &mut [u8],
) -> Result<(), CryptoError> {
    check_signed_parts(message)?;
    let mut scalar = Zeroizing::new(Uint::ZERO);
    curve.private_scalar(private, &mut scalar).map_err(|error| match error {
        CryptoError::NotAKey => CryptoError::Encoding,
        other => other,
    })?;
    let mut digest = [0; SCALAR_512];
    let digest = digest.get_mut(..Curve::<LIMBS>::BYTES).ok_or(CryptoError::Length)?;
    signed_digest(signer, message, digest)?;
    curve.sign_digest(&scalar, &curve.digest_scalar(digest)?, randomness, signature)
}

/// `Verify` on `curve` with the hash of `signer`.
fn verify_on<const LIMBS: usize>(
    curve: &Curve<LIMBS>,
    signer: Signer,
    public: &[u8],
    message: &[&[u8]],
    signature: &[u8],
) -> Result<(), CryptoError> {
    check_signed_parts(message)?;
    let key = curve.verifying_key(public)?;
    let mut digest = [0; SCALAR_512];
    let digest = digest.get_mut(..Curve::<LIMBS>::BYTES).ok_or(CryptoError::Length)?;
    signed_digest(signer, message, digest)?;
    curve.verify_digest(&key, &curve.digest_scalar(digest)?, signature)
}

impl Gost256Gost512KuznyechikMgm {
    /// `ExtractAndExpand(dh, kem_context)` (RFC 9180, Section 4.1).
    fn extract_and_expand(&self, dh: &[u8], enc: &[u8], public: &[u8], shared: &mut [u8]) -> Result<(), CryptoError> {
        if shared.len() != SHARED_SECRET_LENGTH {
            return Err(CryptoError::Length);
        }
        let suite_id = kem_suite_id(KEM_ID);
        let mut prk = Zeroizing::new([0; HASH_LENGTH]);
        labeled_extract(self, &suite_id, b"eae_prk", dh, &mut *prk)?;
        labeled_expand(self, &suite_id, &*prk, b"shared_secret", [enc, public], shared)
    }
}

impl SuiteCrypto for Gost256Gost512KuznyechikMgm {
    fn suite(&self) -> CipherSuite {
        THIS_SUITE
    }

    fn private_lengths(&self) -> PrivateLengths {
        PrivateLengths {
            device: SignatureLengths { private_key: SCALAR_256, candidate: SCALAR_256, randomness: POINT_256 },
            owner: SignatureLengths { private_key: SCALAR_512, candidate: SCALAR_512, randomness: POINT_512 },
            kem_private_key: SCALAR_256,
            kem_seed: SCALAR_256,
            kem_encapsulation_randomness: SCALAR_256,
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

    fn record_key(&self, key: &[u8], sequence_number: u64, out: &mut [u8]) -> Result<(), CryptoError> {
        common::record_key(key, sequence_number, out)
    }

    fn kem_derive_key_pair(&self, ikm: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
        if ikm.len() < SCALAR_256 || private.len() != SCALAR_256 || public.len() != POINT_256 {
            return Err(CryptoError::Length);
        }
        let suite_id = kem_suite_id(KEM_ID);
        let mut prk = Zeroizing::new([0; HASH_LENGTH]);
        let found = labeled_extract(self, &suite_id, b"dkp_prk", ikm, &mut *prk).and_then(|()| {
            for counter in 0..=LAST_CANDIDATE {
                labeled_expand(self, &suite_id, &*prk, b"candidate", [&[counter], &[]], private)?;
                if let Some(byte) = private.last_mut() {
                    *byte &= CANDIDATE_BITMASK;
                }
                let mut scalar = Zeroizing::new(Uint::ZERO);
                if DEVICE_CURVE.private_scalar(private, &mut scalar).is_ok() {
                    return DEVICE_CURVE.public_key(&scalar, public);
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
        DEVICE_CURVE.decode(public)?;
        let mut ephemeral = Zeroizing::new([0; SCALAR_256]);
        let mut dh = Zeroizing::new([0; SCALAR_256]);
        // The randomness is the input keying material of the ephemeral key pair (RFC 9180,
        // Section 4.1), at least Nsk bytes as `DeriveKeyPair` asks.
        self.kem_derive_key_pair(randomness, &mut *ephemeral, enc)?;
        let mut scalar = Zeroizing::new(Uint::ZERO);
        DEVICE_CURVE.private_scalar(&*ephemeral, &mut scalar)?;
        DEVICE_CURVE.shared_x(&scalar, public, &mut *dh)?;
        self.extract_and_expand(&*dh, enc, public, shared)
    }

    fn kem_decap(&self, enc: &[u8], private: &[u8], public: &[u8], shared: &mut [u8]) -> Result<(), CryptoError> {
        if enc.len() != POINT_256 || public.len() != POINT_256 {
            return Err(CryptoError::Length);
        }
        // A private key that is not one is refused as the decapsulation, as in the other suites.
        let mut scalar = Zeroizing::new(Uint::ZERO);
        DEVICE_CURVE.private_scalar(private, &mut scalar).map_err(|error| match error {
            CryptoError::NotAKey => CryptoError::Decap,
            other => other,
        })?;
        let mut dh = Zeroizing::new([0; SCALAR_256]);
        DEVICE_CURVE.shared_x(&scalar, enc, &mut *dh).map_err(|_| CryptoError::Decap)?;
        self.extract_and_expand(&*dh, enc, public, shared)
    }

    #[cfg(any(test, feature = "key-in-library"))]
    fn library_signer(&self) -> &'static dyn LibrarySigner {
        &SUITE
    }

    fn verify(&self, signer: Signer, public: &[u8], message: &[&[u8]], signature: &[u8]) -> Result<(), CryptoError> {
        match signer {
            Signer::Device => verify_on(&DEVICE_CURVE, signer, public, message, signature),
            Signer::Owner => verify_on(&OWNER_CURVE, signer, public, message, signature),
        }
    }

    fn short_code(&self) -> Option<&'static dyn ShortCodeCrypto> {
        Some(&super::sespake::SESPAKE)
    }
}

#[cfg(any(test, feature = "key-in-library"))]
impl LibrarySigner for Gost256Gost512KuznyechikMgm {
    fn device_key_pair(&self, candidate: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
        key_pair(&DEVICE_CURVE, candidate, private, public)
    }

    fn owner_key_pair(&self, candidate: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
        key_pair(&OWNER_CURVE, candidate, private, public)
    }

    fn sign_as_device(
        &self,
        private: &[u8],
        message: &[&[u8]],
        randomness: &[u8],
        signature: &mut [u8],
    ) -> Result<(), CryptoError> {
        sign_on(&DEVICE_CURVE, Signer::Device, private, message, randomness, signature)
    }

    fn sign_as_owner(
        &self,
        private: &[u8],
        message: &[&[u8]],
        randomness: &[u8],
        signature: &mut [u8],
    ) -> Result<(), CryptoError> {
        sign_on(&OWNER_CURVE, Signer::Owner, private, message, randomness, signature)
    }
}

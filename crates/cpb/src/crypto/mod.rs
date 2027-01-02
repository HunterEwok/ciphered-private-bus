// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The cryptography of the bus behind one internal interface, so that the provider of a cipher
//! suite can be replaced whole (format 4.9).
//!
//! - [`SuiteCrypto`] is what the core asks of a cipher suite: hash, HMAC, HKDF, authenticated
//!   encryption, key encapsulation and signatures, each on byte slices of the lengths the suite
//!   sets (format 4.2).
//! - [`LibrarySigner`] makes key pairs and signatures with private keys held in the library, in a
//!   build with the cargo feature `key-in-library` (`api.md` 2.7).
//! - [`suite_crypto`] gives the provider of a suite that this build has; each suite is built only
//!   with its cargo feature.
//! - [`aead_stream`] is the authenticated encryption of a suite over a text that comes in parts.
//! - [`short_code`] is the password-authenticated key exchange of a suite that has a short
//!   bootstrapping code (format 8.6).
//! - [`drbg`] is `HMAC_DRBG` with SHA-256 of NIST SP 800-90A, the generator of every key and random
//!   value in every suite (`api.md` 2.5).
//!
//! Every function checks the length of each slice it is given and fails with a [`CryptoError`]
//! rather than panicking. No secret is part of an error.

pub mod aead_stream;
#[cfg(any(feature = "suite-0x0001", feature = "suite-0x0005", feature = "suite-0x0006"))]
mod dhkem;
pub mod drbg;
#[cfg(any(feature = "suite-0x0004", feature = "suite-0x0006"))]
mod gcm_stream;
#[cfg(feature = "suite-0x0005")]
mod gost256_gost512_kuznyechikmgm;
#[cfg(feature = "suite-0x0005")]
mod gost_curve;
#[cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]
mod hmac_kdf;
#[cfg(feature = "suite-0x0005")]
mod mgm;
#[cfg(any(feature = "suite-0x0002", feature = "suite-0x0003", feature = "suite-0x0004"))]
mod mldsa;
#[cfg(feature = "suite-0x0002")]
mod mldsa44_slhdsa192s_xwing;
#[cfg(feature = "suite-0x0003")]
mod mldsa65_mldsa87_xwing;
#[cfg(feature = "suite-0x0004")]
mod mldsa87_mlkem1024;
#[cfg(feature = "suite-0x0004")]
mod mlkem1024;
#[cfg(all(
    not(cpb_mldsa_backend = "mldsa_native"),
    any(feature = "suite-0x0002", feature = "suite-0x0003", feature = "suite-0x0004"),
    any(test, feature = "key-in-library")
))]
mod one_shot_random;
#[cfg(feature = "suite-0x0001")]
mod p256_chacha20poly1305;
#[cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005"
))]
mod pbkdf2;
pub mod schedule;
mod secrets;
#[cfg(feature = "suite-0x0005")]
mod sespake;
#[cfg(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003"))]
mod sha256_chacha20poly1305;
#[cfg(feature = "suite-0x0004")]
mod sha384_aes256gcm;
pub mod short_code;
#[cfg(feature = "suite-0x0002")]
mod slhdsa;
#[cfg(feature = "suite-0x0006")]
mod sm2_sm4gcm;
#[cfg(feature = "suite-0x0006")]
mod sm3_sm4gcm;
#[cfg(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003", feature = "suite-0x0004"))]
mod spake2plus;
#[cfg(feature = "suite-0x0005")]
mod streebog_kuznyechik;
#[cfg(any(feature = "suite-0x0002", feature = "suite-0x0003"))]
mod xwing;

#[cfg(test)]
mod unit_crypto_vectors;
#[cfg(test)]
mod unit_erasure;
#[cfg(test)]
mod unit_errors;
#[cfg(test)]
mod unit_mldsa;
#[cfg(test)]
mod unit_public_keys;
#[cfg(test)]
mod unit_signature_draws;
#[cfg(test)]
mod unit_sources;
#[cfg(test)]
mod unit_sources_0x0002;
#[cfg(test)]
mod unit_sources_0x0003;
#[cfg(test)]
mod unit_sources_0x0004;
#[cfg(test)]
mod unit_sources_0x0005;
#[cfg(test)]
mod unit_sources_0x0006;
#[cfg(test)]
mod unit_support;

use crate::codec::CipherSuite;

/// Why a cryptographic operation did not give its result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// A slice has a length the operation does not take.
    Length,
    /// A public key, encapsulation or signature is not a valid encoding of its kind.
    Encoding,
    /// Candidate bytes are not a private key of the algorithm: the caller draws new ones
    /// (FIPS 186-5, Appendix A.2.2; RFC 9180, Section 7.1.3).
    NotAKey,
    /// `AEAD-Open` failed: the tag does not match.
    Open,
    /// A signature does not verify.
    Verify,
    /// `Decap` rejected the encapsulation (format 4.9; RFC 9180, Section 7.1.4).
    Decap,
    /// The output asked for is longer than the function gives (RFC 5869, Section 2.3).
    OutputTooLong,
    /// The generator must be seeded again before it gives more (SP 800-90A, Section 9.3.1).
    ReseedRequired,
    /// The signature algorithm gave no signature, which happens with a probability far below any
    /// other failure: ML-DSA ran through every nonce of its loop (FIPS 204, Algorithm 7), or
    /// GOST R 34.10-2012 drew a `k`, `r` or `s` of zero (RFC 7091, Section 6.1), after which the
    /// caller may sign again with new randomness.
    Sign,
}

/// Whose signature: the algorithm of a suite may differ between the two (format 4.2, 4.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signer {
    /// The device signature.
    Device,
    /// The signature of the group owner.
    Owner,
}

/// The lengths of a signature private key and of the bytes it is made from and signed with,
/// which format 4.2 does not list because they never travel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureLengths {
    /// The private key as this crate keeps it.
    pub private_key: usize,
    /// The bytes of the generator a key pair is made from: candidate bytes of a scalar
    /// (FIPS 186-5, Appendix A.2.2), the seed xi of ML-DSA (FIPS 204, Algorithm 1) or the three
    /// seeds of SLH-DSA (FIPS 205, Algorithm 21).
    pub candidate: usize,
    /// The random input of one signature: the additional input of RFC 6979, Section 3.6, `rnd`
    /// of ML-DSA (FIPS 204, Algorithm 2) or `opt_rand` of SLH-DSA (FIPS 205, Algorithm 22).
    pub randomness: usize,
}

/// The lengths of private keys and of the bytes they are made from, which format 4.2 does not
/// list because they never travel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrivateLengths {
    /// The device signature.
    pub device: SignatureLengths,
    /// The signature of the group owner.
    pub owner: SignatureLengths,
    /// `Nsk`: the private key of a session key pair (RFC 9180, Section 7.1).
    pub kem_private_key: usize,
    /// The input keying material of `DeriveKeyPair` that the core draws for a session key pair.
    pub kem_seed: usize,
    /// The random input of one `Encap`: the input keying material of the ephemeral key pair of
    /// DHKEM (RFC 9180, Section 4.1) or `eseed` of X-Wing (\[XWING\], Section 5.4.1).
    pub kem_encapsulation_randomness: usize,
}

impl PrivateLengths {
    /// The lengths of the signature of `signer`.
    #[must_use]
    pub const fn signature(&self, signer: Signer) -> SignatureLengths {
        match signer {
            Signer::Device => self.device,
            Signer::Owner => self.owner,
        }
    }
}

/// The most parts a signed message may be given in (see [`LibrarySigner::sign_as_device`]): pure ML-DSA and
/// SLH-DSA put two bytes of their own before them (FIPS 204, Algorithm 2; FIPS 205, Algorithm 22),
/// in a list of fixed length since the core does not allocate.
pub const MAX_SIGNED_PARTS: usize = 8;

/// The most candidates drawn for one signature key pair ([`LibrarySigner::device_key_pair`]): with a
/// working generator none of them is a key with a probability below 2^-106 in every suite. On
/// P-256 and SM2 fewer than one candidate in 2^31 is refused (FIPS 186-5, Appendix A.2.2), but the
/// order of the 256-bit curve of suite 0x0005 is about 2^254 (RFC 7836, Appendix A.2), so that only
/// one 32-byte candidate in four is a key there.
pub(crate) const MAX_KEY_CANDIDATES: usize = 256;

/// Copies `bytes` into `out` of the same length, and refuses any other length.
fn write_exact(out: &mut [u8], bytes: &[u8]) -> Result<(), CryptoError> {
    if out.len() != bytes.len() {
        return Err(CryptoError::Length);
    }
    out.copy_from_slice(bytes);
    Ok(())
}

/// Refuses a signed message in more than [`MAX_SIGNED_PARTS`] parts, in every suite alike.
#[cfg(any(
    feature = "suite-0x0001",
    feature = "suite-0x0002",
    feature = "suite-0x0003",
    feature = "suite-0x0004",
    feature = "suite-0x0005",
    feature = "suite-0x0006"
))]
const fn check_signed_parts(message: &[&[u8]]) -> Result<(), CryptoError> {
    if message.len() > MAX_SIGNED_PARTS { Err(CryptoError::Length) } else { Ok(()) }
}

/// A function that passes bytes, in order, to the function it is given: the input of
/// [`SuiteCrypto::hash_fed`] and [`SuiteCrypto::hmac_fed`].
pub type Feed<'f> = &'f mut dyn FnMut(&mut dyn FnMut(&[u8]));

/// What the core asks of the provider of one cipher suite (format 4.9).
///
/// A list of slices stands for their concatenation, so that no caller has to copy parts into
/// one buffer.
pub trait SuiteCrypto: Sync {
    /// The suite.
    fn suite(&self) -> CipherSuite;

    /// The lengths of the private keys of the suite.
    fn private_lengths(&self) -> PrivateLengths;

    /// `Hash`: writes Nh bytes into `out`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if `out` is not Nh bytes.
    fn hash(&self, parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError>;

    /// `Hash` of the bytes that `feed` passes, in order, to the function it is given: a value
    /// written field by field is hashed without being held whole.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if `out` is not Nh bytes.
    fn hash_fed(&self, feed: Feed<'_>, out: &mut [u8]) -> Result<(), CryptoError>;

    /// `HMAC` with the hash of the suite (RFC 2104): writes Nh bytes into `out`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if `out` is not Nh bytes.
    fn hmac(&self, key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError>;

    /// `HMAC` of the bytes that `feed` passes on, as [`SuiteCrypto::hash_fed`].
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if `out` is not Nh bytes.
    fn hmac_fed(&self, key: &[u8], feed: Feed<'_>, out: &mut [u8]) -> Result<(), CryptoError>;

    /// `HKDF-Extract(salt, IKM)` (RFC 5869, Section 2.2): writes the Nh-byte PRK into `prk`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if `prk` is not Nh bytes.
    fn hkdf_extract(&self, salt: &[u8], ikm: &[&[u8]], prk: &mut [u8]) -> Result<(), CryptoError>;

    /// `HKDF-Expand(PRK, info, L)` (RFC 5869, Section 2.3), L being the length of `out`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if `prk` is shorter than Nh bytes,
    /// [`CryptoError::OutputTooLong`] if `out` is longer than 255 Nh bytes.
    fn hkdf_expand(&self, prk: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError>;

    /// `AEAD-Seal`: `buffer` holds the plaintext followed by Nt bytes; afterwards it holds the
    /// ciphertext with the tag at its end.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if the key is not Nk bytes, the nonce not Nn bytes, or `buffer`
    /// shorter than Nt bytes.
    fn aead_seal(&self, key: &[u8], nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError>;

    /// `AEAD-Open`: `buffer` holds the ciphertext with the tag at its end; on success its first
    /// bytes, all but the last Nt, hold the plaintext. On failure the plaintext is not released:
    /// `buffer` keeps the ciphertext.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] as for [`Self::aead_seal`], [`CryptoError::Open`] if the tag does
    /// not match.
    fn aead_open(&self, key: &[u8], nonce: &[u8], aad: &[u8], buffer: &mut [u8]) -> Result<(), CryptoError>;

    /// Begins `AEAD-Seal` or `AEAD-Open` of a text that comes in parts: the same bytes as
    /// [`Self::aead_seal`] and [`Self::aead_open`] give for the whole of it.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if the key is not Nk bytes or the nonce not Nn bytes.
    fn aead_stream(&self, key: &[u8], nonce: &[u8], aad: &[u8]) -> Result<aead_stream::AeadStream, CryptoError>;

    /// The key that seals and opens the packet of `sequence_number` under the Nk-byte packet key
    /// `key` (format 9.2): `key` itself, or `TLSTREE(key, sequence_number)` in suite 0x0005
    /// (format 4.7).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if `key` or `out` is not Nk bytes.
    fn record_key(&self, key: &[u8], sequence_number: u64, out: &mut [u8]) -> Result<(), CryptoError> {
        let _ = sequence_number;
        if key.len() != self.suite().lengths().aead_key {
            return Err(CryptoError::Length);
        }
        write_exact(out, key)
    }

    /// `DeriveKeyPair(ikm)` of the KEM (RFC 9180, Section 7.1.3): a session key pair.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] if a slice has the wrong length, [`CryptoError::NotAKey`] in the
    /// case RFC 9180 calls `DeriveKeyPairError`.
    fn kem_derive_key_pair(&self, ikm: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError>;

    /// `Encap(pkR)` with `randomness` of [`PrivateLengths::kem_encapsulation_randomness`] bytes
    /// from the generator of the core (RFC 9180, Section 4.1; \[XWING\], Section 5.4.1): writes
    /// the Nss-byte shared secret and the Nenc-byte encapsulation.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] for a wrong length, [`CryptoError::Encoding`] if the public key is
    /// not one (format 4.9).
    fn kem_encap(&self, public: &[u8], randomness: &[u8], shared: &mut [u8], enc: &mut [u8])
    -> Result<(), CryptoError>;

    /// `Decap(enc, skR)`, `public` being the public key of `private` (RFC 9180, Section 4.1).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] for a wrong length, [`CryptoError::Decap`] if the encapsulation is
    /// rejected (format 4.9).
    fn kem_decap(&self, enc: &[u8], private: &[u8], public: &[u8], shared: &mut [u8]) -> Result<(), CryptoError>;

    /// What makes key pairs and signatures of the suite: only in a build that holds private keys in the
    /// library ([`library_signer`] asks for it in every build).
    #[cfg(any(test, feature = "key-in-library"))]
    fn library_signer(&self) -> &'static dyn LibrarySigner;

    /// [`LibrarySigner::device_key_pair`] or [`LibrarySigner::owner_key_pair`], by `signer`.
    ///
    /// # Errors
    ///
    /// Those of the function it calls.
    #[cfg(any(test, feature = "key-in-library"))]
    fn signature_key_pair(
        &self,
        signer: Signer,
        candidate: &[u8],
        private: &mut [u8],
        public: &mut [u8],
    ) -> Result<(), CryptoError> {
        match signer {
            Signer::Device => self.library_signer().device_key_pair(candidate, private, public),
            Signer::Owner => self.library_signer().owner_key_pair(candidate, private, public),
        }
    }

    /// [`LibrarySigner::sign_as_device`] or [`LibrarySigner::sign_as_owner`], by `signer`.
    ///
    /// # Errors
    ///
    /// Those of the function it calls.
    #[cfg(any(test, feature = "key-in-library"))]
    fn sign(
        &self,
        signer: Signer,
        private: &[u8],
        message: &[&[u8]],
        randomness: &[u8],
        signature: &mut [u8],
    ) -> Result<(), CryptoError> {
        match signer {
            Signer::Device => self.library_signer().sign_as_device(private, message, randomness, signature),
            Signer::Owner => self.library_signer().sign_as_owner(private, message, randomness, signature),
        }
    }

    /// `Verify(public_key, message, signature)` (format 4.9).
    ///
    /// Public keys have no check of form of their own: a line, an announcement or a group state
    /// that carries a public key which is not a key of its algorithm is read like any other. Such
    /// a key is refused here, and every error of this function is the failure of the signature
    /// check, at its place in the order of checks. In the suites with elliptic curves a key is
    /// refused when its point is not on the curve or a coordinate is not below the prime of the
    /// field; in suite 0x0005, on the curve with cofactor 4, also when its point is outside the
    /// subgroup of order `q`, where every key `Q = dP` of RFC 7091 lies.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] for more than [`MAX_SIGNED_PARTS`] parts,
    /// [`CryptoError::Encoding`] if the public key or the signature is not a valid encoding,
    /// [`CryptoError::Verify`] if the signature does not verify.
    fn verify(&self, signer: Signer, public: &[u8], message: &[&[u8]], signature: &[u8]) -> Result<(), CryptoError>;

    /// The key exchange that checks a short bootstrapping code, or `None` in a suite that has no
    /// such code (format 8.6).
    fn short_code(&self) -> Option<&'static dyn short_code::ShortCodeCrypto>;
}

/// Key pairs and signatures of one cipher suite with private keys held in the library (format 4.9).
///
/// The device signature and that of the group owner are functions of their own: a call for one
/// never leads to the algorithm of the other, whose stack may be several times as deep.
pub trait LibrarySigner: Sync {
    /// The key pair of a device signature from candidate bytes of the generator, of
    /// [`SignatureLengths::candidate`] bytes (FIPS 186-5, Appendix A.2.2, for ECDSA; FIPS 204,
    /// Algorithm 6; FIPS 205, Algorithm 18).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] for a wrong length, [`CryptoError::NotAKey`] if the candidate is
    /// not a private key: the caller draws a new one.
    fn device_key_pair(&self, candidate: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError>;

    /// The key pair of a signature of the group owner, as [`Self::device_key_pair`].
    ///
    /// # Errors
    ///
    /// As [`Self::device_key_pair`].
    fn owner_key_pair(&self, candidate: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError>;

    /// `Sign(private_key, message)` (format 4.9) of a device, with `randomness` from the generator
    /// of the core. ECDSA, ML-DSA and SLH-DSA sign hedged, neither purely random nor purely
    /// deterministic: `randomness` is the additional input of RFC 6979, `rnd` and `opt_rand`.
    /// GOST R 34.10-2012 and SM2 sign with a random k drawn from `randomness` alone, as their
    /// standards give it (format 4.7, 4.8). ML-DSA and SLH-DSA sign in their pure form with an
    /// empty context (format 4.4).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Length`] for a wrong length or more than [`MAX_SIGNED_PARTS`] parts,
    /// [`CryptoError::Encoding`] if the private key is not one, [`CryptoError::Sign`] if ML-DSA
    /// finds no signature within the bound of its loop, or if `k`, `r` or `s` of GOST R 34.10-2012
    /// or SM2 is zero: the caller signs again with new bytes.
    fn sign_as_device(
        &self,
        private: &[u8],
        message: &[&[u8]],
        randomness: &[u8],
        signature: &mut [u8],
    ) -> Result<(), CryptoError>;

    /// `Sign(private_key, message)` (format 4.9) of the group owner, as [`Self::sign_as_device`].
    ///
    /// # Errors
    ///
    /// As [`Self::sign_as_device`].
    fn sign_as_owner(
        &self,
        private: &[u8],
        message: &[&[u8]],
        randomness: &[u8],
        signature: &mut [u8],
    ) -> Result<(), CryptoError>;
}

/// What makes key pairs and signatures of the suite of `crypto`, or `None` in a build that holds no
/// private key in the library (`api.md` 2.7).
#[cfg(any(test, feature = "key-in-library"))]
#[must_use]
pub fn library_signer(crypto: &dyn SuiteCrypto) -> Option<&'static dyn LibrarySigner> {
    Some(crypto.library_signer())
}

/// What makes key pairs and signatures of the suite of `crypto`, or `None` in a build that holds no
/// private key in the library (`api.md` 2.7).
#[cfg(not(any(test, feature = "key-in-library")))]
#[must_use]
pub const fn library_signer(_crypto: &dyn SuiteCrypto) -> Option<&'static dyn LibrarySigner> {
    None
}

/// The most random values drawn for one signature. GOST R 34.10-2012 (RFC 7091, Section 6.1, steps 3
/// to 5) and SM2 (GB/T 32918.2, Section 6.1, steps A3 to A6) have the signer draw a new `k` when `k`,
/// `r` or `s` is zero, which one draw gives with a probability of about `1 / q`. The loop has a bound,
/// as every loop of the core: a second draw fails after the first with a probability of about
/// `1 / q^2`, so that a signer whose third draw fails has a generator that gives no random bytes.
pub(crate) const MAX_SIGNATURE_DRAWS: u32 = 3;

/// Makes one signature with `sign`, which takes the random bytes of the signature: draws them into
/// `randomness` with `draw`, and draws again while the signature asks for a new random value
/// ([`CryptoError::Sign`]), at most [`MAX_SIGNATURE_DRAWS`] times in all.
///
/// # Errors
///
/// What `draw` gives when it fails. Inside, what `sign` gave last.
pub(crate) fn sign_with_new_draws<E>(
    randomness: &mut [u8],
    draw: &mut dyn FnMut(&mut [u8]) -> Result<(), E>,
    sign: &mut dyn FnMut(&[u8]) -> Result<(), CryptoError>,
) -> Result<Result<(), CryptoError>, E> {
    let mut signed = Err(CryptoError::Sign);
    for _ in 0..MAX_SIGNATURE_DRAWS {
        draw(randomness)?;
        signed = sign(randomness);
        if signed != Err(CryptoError::Sign) {
            break;
        }
    }
    Ok(signed)
}

/// The provider of `suite`, or `None` if this build does not have the suite.
#[must_use]
pub const fn suite_crypto(suite: CipherSuite) -> Option<&'static dyn SuiteCrypto> {
    match suite {
        #[cfg(feature = "suite-0x0001")]
        CipherSuite::P256ChaCha20Poly1305Sha256 => Some(&p256_chacha20poly1305::SUITE),
        #[cfg(feature = "suite-0x0002")]
        CipherSuite::MlDsa44SlhDsa192sXWingChaCha20Poly1305Sha256 => Some(&mldsa44_slhdsa192s_xwing::SUITE),
        #[cfg(feature = "suite-0x0003")]
        CipherSuite::MlDsa65MlDsa87XWingChaCha20Poly1305Sha256 => Some(&mldsa65_mldsa87_xwing::SUITE),
        #[cfg(feature = "suite-0x0004")]
        CipherSuite::MlDsa87MlKem1024Aes256GcmSha384 => Some(&mldsa87_mlkem1024::SUITE),
        #[cfg(feature = "suite-0x0005")]
        CipherSuite::Gost256Gost512KuznyechikMgmStreebog256 => Some(&gost256_gost512_kuznyechikmgm::SUITE),
        #[cfg(feature = "suite-0x0006")]
        CipherSuite::Sm2Sm4GcmSm3 => Some(&sm2_sm4gcm::SUITE),
        // A build with every suite has no other.
        #[cfg(not(all(
            feature = "suite-0x0001",
            feature = "suite-0x0002",
            feature = "suite-0x0003",
            feature = "suite-0x0004",
            feature = "suite-0x0005",
            feature = "suite-0x0006"
        )))]
        _ => None,
    }
}

/// Whether two byte strings are equal, in time that depends only on their lengths.
#[must_use]
pub fn equal_in_constant_time(left: &[u8], right: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    left.ct_eq(right).into()
}

// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Owner keys that a group owner keeps as bytes (`api.md` 8.1): a key pair made from random bytes or
//! from a seed that the group owner keeps in its place, and a signature with it. None of them takes a
//! core or keeps a key, and each erases what it works with before it returns.
//!
//! The private key is given in the form of this library, which begins with the version of that form
//! as a record does:
//!
//! | Form | Fields after `form` (u16) | Length |
//! | --- | --- | --- |
//! | 1 | `cipher_suite` (u16); the private key as the cryptography of the suite keeps it | 4 + the private key |

use zeroize::{Zeroize, Zeroizing};

use crate::codec::CipherSuite;
use crate::crypto::drbg::HmacDrbg;
use crate::crypto::{CryptoError, MAX_KEY_CANDIDATES, Signer, library_signer, sign_with_new_draws, suite_crypto};
use crate::device::random::MIN_ENTROPY_LENGTH;
use crate::stack;
use crate::status::Status;

/// The form of the private key that this library writes and reads.
pub const PRIVATE_KEY_FORM: u16 = 1;

/// Bytes of the form.
const FORM_LENGTH: usize = 2;

/// Bytes of the cipher suite.
const SUITE_LENGTH: usize = 2;

/// Bytes before the private key itself.
const HEADER_LENGTH: usize = FORM_LENGTH + SUITE_LENGTH;

/// The most bytes drawn at once: the candidate of a key pair or the random input of a signature of
/// the group owner, in every suite (a test checks each).
const MAX_DRAWN_BYTES: usize = 128;

/// What the generator of a key pair is made for, and that of a signature (NIST SP 800-90A,
/// Section 8.7.1): random bytes given to both by mistake give two unrelated streams.
const KEY_PAIR_PURPOSE: &[u8] = b"CPB owner key pair";
/// See [`KEY_PAIR_PURPOSE`].
const SIGNATURE_PURPOSE: &[u8] = b"CPB owner signature";

/// The lengths of the two keys of an owner key pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerKeyPairLengths {
    /// The private key in the form of this library.
    pub private_key: usize,
    /// The public key, Nko bytes.
    pub public_key: usize,
}

/// The lengths of the owner key pair of `cipher_suite`.
///
/// # Errors
///
/// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite this build does not carry.
pub fn owner_key_pair_lengths(cipher_suite: u32) -> Result<OwnerKeyPairLengths, Status> {
    let suite = supported(cipher_suite)?;
    let crypto = suite_crypto(suite).ok_or(Status::UnsupportedCipherSuite)?;
    let private = crypto.private_lengths().signature(Signer::Owner).private_key;
    Ok(OwnerKeyPairLengths {
        private_key: HEADER_LENGTH.checked_add(private).ok_or(Status::Internal)?,
        public_key: suite.lengths().owner_key,
    })
}

/// Makes the owner key pair of `cipher_suite` from `random_bytes` into `private_key` and
/// `public_key`, each of its length in [`owner_key_pair_lengths`]. A failure leaves zeros in both.
///
/// # Errors
///
/// - `CPB_STATUS_NOT_BUILT` in a build that holds no private key in the library.
/// - `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite this build does not carry.
/// - `CPB_STATUS_NEEDS_ENTROPY` for fewer than `CPB_MIN_ENTROPY_LENGTH` random bytes.
/// - `CPB_STATUS_INTERNAL` for a buffer of another length, or if no candidate is a key.
pub fn make_owner_key_pair(
    cipher_suite: u32,
    random_bytes: &[u8],
    private_key: &mut [u8],
    public_key: &mut [u8],
) -> Result<(), Status> {
    let suite = supported(cipher_suite);
    let made =
        suite.and_then(|suite| stack::with_all_erased(suite, || make(suite, random_bytes, private_key, public_key)));
    if made.is_err() {
        private_key.zeroize();
        public_key.zeroize();
    }
    made
}

/// The work of [`make_owner_key_pair`].
fn make(suite: CipherSuite, random_bytes: &[u8], private_key: &mut [u8], public_key: &mut [u8]) -> Result<(), Status> {
    let crypto = suite_crypto(suite).ok_or(Status::UnsupportedCipherSuite)?;
    let signer = library_signer(crypto).ok_or(Status::NotBuilt)?;
    let mut place = None;
    let generator = generator_of(&mut place, random_bytes, KEY_PAIR_PURPOSE)?;
    let private = private_place(suite, private_key)?;
    let mut drawn = Zeroizing::new([0; MAX_DRAWN_BYTES]);
    let length = crypto.private_lengths().signature(Signer::Owner).candidate;
    let candidate = drawn.get_mut(..length).ok_or(Status::Internal)?;
    for _ in 0..MAX_KEY_CANDIDATES {
        generator.generate(candidate, &[]).map_err(|_| Status::Internal)?;
        match signer.owner_key_pair(candidate, private, public_key) {
            Ok(()) => return Ok(()),
            Err(CryptoError::NotAKey) => {}
            Err(_) => return Err(Status::Internal),
        }
    }
    Err(Status::Internal)
}

/// Writes the form and the cipher suite at the start of `private_key`; the place of the private key itself
/// after them.
fn private_place(suite: CipherSuite, private_key: &mut [u8]) -> Result<&mut [u8], Status> {
    let (header, private) = private_key.split_at_mut_checked(HEADER_LENGTH).ok_or(Status::Internal)?;
    let (form, suite_place) = header.split_at_mut_checked(FORM_LENGTH).ok_or(Status::Internal)?;
    form.copy_from_slice(&PRIVATE_KEY_FORM.to_be_bytes());
    suite_place.copy_from_slice(&suite.value().to_be_bytes());
    Ok(private)
}

/// Bytes of the seed of an owner key pair of `cipher_suite` (`owner_key_seed` of `cpb_suite_lengths`): what
/// the signature of the group owner of the suite makes a key pair from (`api.md` 8.1).
///
/// # Errors
///
/// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite this build does not carry.
pub fn owner_key_seed_length(cipher_suite: u32) -> Result<usize, Status> {
    let crypto = suite_crypto(supported(cipher_suite)?).ok_or(Status::UnsupportedCipherSuite)?;
    Ok(crypto.private_lengths().signature(Signer::Owner).candidate)
}

/// Makes the owner key pair that `seed` determines in `cipher_suite` into `private_key` and `public_key`,
/// each of its length in [`owner_key_pair_lengths`]: the same seed gives the same key pair. A failure leaves
/// zeros in both.
///
/// # Errors
///
/// - `CPB_STATUS_NOT_BUILT` in a build that holds no private key in the library.
/// - `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite this build does not carry.
/// - `CPB_STATUS_INVALID_ARGUMENT` for a seed of another length than [`owner_key_seed_length`], or one
///   outside the range of the private keys of the suite.
/// - `CPB_STATUS_INTERNAL` for a buffer of another length.
pub fn make_owner_key_pair_from_seed(
    cipher_suite: u32,
    seed: &[u8],
    private_key: &mut [u8],
    public_key: &mut [u8],
) -> Result<(), Status> {
    let suite = supported(cipher_suite);
    let made =
        suite.and_then(|suite| stack::with_all_erased(suite, || make_from_seed(suite, seed, private_key, public_key)));
    if made.is_err() {
        private_key.zeroize();
        public_key.zeroize();
    }
    made
}

/// The work of [`make_owner_key_pair_from_seed`].
fn make_from_seed(
    suite: CipherSuite,
    seed: &[u8],
    private_key: &mut [u8],
    public_key: &mut [u8],
) -> Result<(), Status> {
    let crypto = suite_crypto(suite).ok_or(Status::UnsupportedCipherSuite)?;
    let signer = library_signer(crypto).ok_or(Status::NotBuilt)?;
    if seed.len() != crypto.private_lengths().signature(Signer::Owner).candidate {
        return Err(Status::InvalidArgument);
    }
    let private = private_place(suite, private_key)?;
    let mut held = Zeroizing::new([0; MAX_DRAWN_BYTES]);
    let candidate = held.get_mut(..seed.len()).ok_or(Status::Internal)?;
    candidate.copy_from_slice(seed);
    if keeps_least_significant_byte_first(suite) {
        candidate.reverse();
    }
    signer.owner_key_pair(candidate, private, public_key).map_err(|error| match error {
        CryptoError::NotAKey => Status::InvalidArgument,
        _ => Status::Internal,
    })
}

/// Whether the cryptography of `suite` keeps the private owner key, an integer, with its least significant
/// byte first (format 4.7), while a seed has the most significant byte first in every suite (`api.md` 8.1).
const fn keeps_least_significant_byte_first(suite: CipherSuite) -> bool {
    matches!(suite, CipherSuite::Gost256Gost512KuznyechikMgmStreebog256)
}

/// Bytes of a signature of the group owner with `cipher_suite`, Nso.
///
/// # Errors
///
/// `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite this build does not carry.
pub fn owner_signature_length(cipher_suite: u32) -> Result<usize, Status> {
    supported(cipher_suite).map(|suite| suite.lengths().owner_signature)
}

/// Signs `content`, the `signed_content` of a signature request, with `private_key` in the form of
/// this library into `signature` of [`owner_signature_length`] bytes, with the random value of the
/// signature made from `random_bytes`. A failure leaves zeros in `signature`.
///
/// # Errors
///
/// - `CPB_STATUS_NOT_BUILT` in a build that holds no private key in the library.
/// - `CPB_STATUS_UNSUPPORTED_CIPHER_SUITE` for a suite this build does not carry.
/// - `CPB_STATUS_INVALID_ARGUMENT` for a private key of another form or cipher suite, or one that
///   is none.
/// - `CPB_STATUS_NEEDS_ENTROPY` for fewer than `CPB_MIN_ENTROPY_LENGTH` random bytes.
/// - `CPB_STATUS_INTERNAL` for a buffer of another length, or if the signature cannot be made.
pub fn sign_with_owner_key(
    cipher_suite: u32,
    private_key: &[u8],
    random_bytes: &[u8],
    content: &[u8],
    signature: &mut [u8],
) -> Result<(), Status> {
    let suite = supported(cipher_suite);
    let signed = suite
        .and_then(|suite| stack::with_all_erased(suite, || sign(suite, private_key, random_bytes, content, signature)));
    if signed.is_err() {
        signature.zeroize();
    }
    signed
}

/// The work of [`sign_with_owner_key`].
fn sign(
    suite: CipherSuite,
    private_key: &[u8],
    random_bytes: &[u8],
    content: &[u8],
    signature: &mut [u8],
) -> Result<(), Status> {
    let crypto = suite_crypto(suite).ok_or(Status::UnsupportedCipherSuite)?;
    let signer = library_signer(crypto).ok_or(Status::NotBuilt)?;
    let lengths = crypto.private_lengths().signature(Signer::Owner);
    let (header, private) = private_key.split_at_checked(HEADER_LENGTH).ok_or(Status::InvalidArgument)?;
    let (form, key_suite) = header.split_at_checked(FORM_LENGTH).ok_or(Status::Internal)?;
    if form != PRIVATE_KEY_FORM.to_be_bytes()
        || key_suite != suite.value().to_be_bytes()
        || private.len() != lengths.private_key
    {
        return Err(Status::InvalidArgument);
    }
    let mut place = None;
    let generator = generator_of(&mut place, random_bytes, SIGNATURE_PURPOSE)?;
    let mut drawn = Zeroizing::new([0; MAX_DRAWN_BYTES]);
    let randomness = drawn.get_mut(..lengths.randomness).ok_or(Status::Internal)?;
    // A signature that asks for a new random value gets the next bytes of the same generator.
    let made = sign_with_new_draws(
        randomness,
        &mut |bytes| generator.generate(bytes, &[]).map_err(|_| Status::Internal),
        &mut |bytes| signer.sign_as_owner(private, &[content], bytes, signature),
    )?;
    made.map_err(|error| match error {
        CryptoError::Encoding => Status::InvalidArgument,
        _ => Status::Internal,
    })
}

/// The suite of the number `cipher_suite`, if this build carries it.
fn supported(cipher_suite: u32) -> Result<CipherSuite, Status> {
    u16::try_from(cipher_suite)
        .ok()
        .and_then(CipherSuite::from_value)
        .filter(|suite| suite_crypto(*suite).is_some())
        .ok_or(Status::UnsupportedCipherSuite)
}

/// The generator made from all of `random_bytes` for `purpose`, as the first seed of a core is: the
/// nonce is part of the bytes (NIST SP 800-90A, Section 8.6.7). It stays in `place`.
fn generator_of<'p>(
    place: &'p mut Option<HmacDrbg>,
    random_bytes: &[u8],
    purpose: &[u8],
) -> Result<&'p mut HmacDrbg, Status> {
    if random_bytes.len() < MIN_ENTROPY_LENGTH {
        return Err(Status::NeedsEntropy);
    }
    Ok(HmacDrbg::instantiate_in(place, random_bytes, &[], purpose))
}

#[cfg(test)]
mod tests;

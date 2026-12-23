// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The parameter sets of ML-DSA, each with the functions of the library that were compiled for it.

use core::ffi::c_int;
use core::fmt;
use core::ptr;

/// Bytes of the seed xi of a key pair (FIPS 204, Algorithm 6).
pub const SEED_LENGTH: usize = 32;
/// Bytes of `rnd`, the random input of a signature (FIPS 204, Algorithm 7).
pub const RANDOMNESS_LENGTH: usize = 32;
/// Bytes of the message representative mu (FIPS 204, Algorithm 7).
pub const REPRESENTATIVE_LENGTH: usize = 64;

/// What the library returns when it did what it was asked.
const DONE: c_int = 0;
/// `externalmu`: the message given is mu.
const MESSAGE_IS_REPRESENTATIVE: c_int = 1;
/// The prefix of the message: none with mu, which holds it already.
const NO_PREFIX: *const u8 = ptr::null();
const NO_PREFIX_LENGTH: usize = 0;

/// Why a function did not give its result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A slice has another length than the parameter set gives.
    Length,
    /// The library refused; the number is one of the codes `MLD_ERR_` of its header
    /// `mldsa_native.h`. A signature that does not verify is refused so.
    Library(c_int),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length => formatter.write_str("a slice has another length than the parameter set gives"),
            Self::Library(code) => write!(formatter, "mldsa-native returned the code {code}"),
        }
    }
}

impl core::error::Error for Error {}

/// A parameter set of ML-DSA (FIPS 204, Section 4).
pub trait ParameterSet {
    /// Bytes of an encoded public key.
    const PUBLIC_KEY_LENGTH: usize;
    /// Bytes of a signature.
    const SIGNATURE_LENGTH: usize;
    /// The expanded private key as FIPS 204, Algorithm 24, encodes it: an array of bytes. It is secret,
    /// and the caller erases it.
    type PrivateKey: AsRef<[u8]>;
    /// An array to write a private key into.
    const EMPTY_PRIVATE_KEY: Self::PrivateKey;

    /// Makes the key pair of `seed` (FIPS 204, Algorithm 6).
    ///
    /// # Errors
    ///
    /// [`Error::Length`] if `public` has another length, [`Error::Library`] if the library refuses.
    fn key_pair(seed: &[u8; SEED_LENGTH], private: &mut Self::PrivateKey, public: &mut [u8]) -> Result<(), Error>;

    /// Makes the expanded private key of `seed` alone.
    ///
    /// # Errors
    ///
    /// [`Error::Library`] if the library refuses.
    fn private_key(seed: &[u8; SEED_LENGTH], private: &mut Self::PrivateKey) -> Result<(), Error>;

    /// Signs with an encoded private key (FIPS 204, Algorithm 7, with `representative` for mu of line 6).
    ///
    /// # Errors
    ///
    /// [`Error::Length`] if `private` or `signature` has another length, [`Error::Library`] if the
    /// library finds no signature; `signature` then holds zeros.
    fn sign(
        private: &[u8],
        representative: &[u8; REPRESENTATIVE_LENGTH],
        randomness: &[u8; RANDOMNESS_LENGTH],
        signature: &mut [u8],
    ) -> Result<(), Error>;

    /// Checks a signature (FIPS 204, Algorithm 8, with `representative` for mu of line 7).
    ///
    /// # Errors
    ///
    /// [`Error::Length`] if `public` or `signature` has another length, [`Error::Library`] if the
    /// signature does not verify.
    fn verify(public: &[u8], representative: &[u8; REPRESENTATIVE_LENGTH], signature: &[u8]) -> Result<(), Error>;
}

/// The result that the code `returned` by the library stands for.
const fn result_of(returned: c_int) -> Result<(), Error> {
    if returned == DONE { Ok(()) } else { Err(Error::Library(returned)) }
}

/// A parameter set: its lengths (FIPS 204, Section 4, Table 2) and the names of its functions in
/// `crates/cpb-mldsa-native/c/all_parameter_sets.c`, whose types are those of `mldsa_native.h`.
macro_rules! parameter_set {
    (
        $(#[$documentation:meta])*
        $name:ident in $module:ident,
        public_key: $public_key:literal,
        private_key: $private_key:literal,
        signature: $signature:literal,
        functions: $key_pair_name:literal, $sign_name:literal, $verify_name:literal
    ) => {
        mod $module {
            use core::ffi::c_int;

            use super::{RANDOMNESS_LENGTH, SEED_LENGTH};

            /// Bytes of the encoded public key.
            pub(super) const PUBLIC_KEY: usize = $public_key;
            /// Bytes of the encoded private key.
            pub(super) const PRIVATE_KEY: usize = $private_key;
            /// Bytes of a signature.
            pub(super) const SIGNATURE: usize = $signature;

            #[allow(unsafe_code, reason = "declares the functions of the library as its header does")]
            unsafe extern "C" {
                #[link_name = $key_pair_name]
                pub(super) fn key_pair(
                    public: *mut [u8; PUBLIC_KEY],
                    private: *mut [u8; PRIVATE_KEY],
                    seed: *const [u8; SEED_LENGTH],
                ) -> c_int;

                #[link_name = $sign_name]
                pub(super) fn sign(
                    signature: *mut [u8; SIGNATURE],
                    message: *const u8,
                    message_length: usize,
                    prefix: *const u8,
                    prefix_length: usize,
                    randomness: *const [u8; RANDOMNESS_LENGTH],
                    private: *const [u8; PRIVATE_KEY],
                    message_is_representative: c_int,
                ) -> c_int;

                #[link_name = $verify_name]
                pub(super) fn verify(
                    signature: *const [u8; SIGNATURE],
                    message: *const u8,
                    message_length: usize,
                    prefix: *const u8,
                    prefix_length: usize,
                    public: *const [u8; PUBLIC_KEY],
                    message_is_representative: c_int,
                ) -> c_int;
            }

        }

        $(#[$documentation])*
        #[derive(Clone, Copy, Debug)]
        pub struct $name;

        impl ParameterSet for $name {
            const PUBLIC_KEY_LENGTH: usize = $module::PUBLIC_KEY;
            const SIGNATURE_LENGTH: usize = $module::SIGNATURE;
            type PrivateKey = [u8; $module::PRIVATE_KEY];
            const EMPTY_PRIVATE_KEY: Self::PrivateKey = [0; $module::PRIVATE_KEY];

            fn key_pair(
                seed: &[u8; SEED_LENGTH],
                private: &mut Self::PrivateKey,
                public: &mut [u8],
            ) -> Result<(), Error> {
                let public = <&mut [u8; $module::PUBLIC_KEY]>::try_from(public).map_err(|_| Error::Length)?;
                // SAFETY: the library reads 32 bytes of the seed and writes the two keys whole; the
                // references are to arrays of these lengths, and none overlaps another.
                #[allow(unsafe_code, reason = "calls the library")]
                let returned = unsafe { $module::key_pair(public, private, seed) };
                result_of(returned)
            }

            fn private_key(seed: &[u8; SEED_LENGTH], private: &mut Self::PrivateKey) -> Result<(), Error> {
                Self::key_pair(seed, private, &mut [0; $module::PUBLIC_KEY])
            }

            fn sign(
                private: &[u8],
                representative: &[u8; REPRESENTATIVE_LENGTH],
                randomness: &[u8; RANDOMNESS_LENGTH],
                signature: &mut [u8],
            ) -> Result<(), Error> {
                let private = <&Self::PrivateKey>::try_from(private).map_err(|_| Error::Length)?;
                let signature = <&mut [u8; $module::SIGNATURE]>::try_from(signature).map_err(|_| Error::Length)?;
                // SAFETY: the library reads the private key, the randomness and as many bytes of the
                // message as it is told, writes the signature whole, and reads no prefix if the
                // message is mu; the references are to arrays of these lengths, and the signature
                // overlaps none of the others.
                #[allow(unsafe_code, reason = "calls the library")]
                let returned = unsafe {
                    $module::sign(
                        signature,
                        representative.as_ptr(),
                        representative.len(),
                        NO_PREFIX,
                        NO_PREFIX_LENGTH,
                        randomness,
                        private,
                        MESSAGE_IS_REPRESENTATIVE,
                    )
                };
                result_of(returned)
            }

            fn verify(
                public: &[u8],
                representative: &[u8; REPRESENTATIVE_LENGTH],
                signature: &[u8],
            ) -> Result<(), Error> {
                let public = <&[u8; $module::PUBLIC_KEY]>::try_from(public).map_err(|_| Error::Length)?;
                let signature = <&[u8; $module::SIGNATURE]>::try_from(signature).map_err(|_| Error::Length)?;
                // SAFETY: the library reads the public key, the signature and as many bytes of the
                // message as it is told, writes nothing of the caller's, and reads no prefix if the
                // message is mu; the references are to arrays of these lengths.
                #[allow(unsafe_code, reason = "calls the library")]
                let returned = unsafe {
                    $module::verify(
                        signature,
                        representative.as_ptr(),
                        representative.len(),
                        NO_PREFIX,
                        NO_PREFIX_LENGTH,
                        public,
                        MESSAGE_IS_REPRESENTATIVE,
                    )
                };
                result_of(returned)
            }
        }
    };
}

parameter_set! {
    /// ML-DSA-44.
    MlDsa44 in mldsa44,
    public_key: 1312,
    private_key: 2560,
    signature: 2420,
    functions: "cpb_mldsa44_keypair_internal", "cpb_mldsa44_signature_internal", "cpb_mldsa44_verify_internal"
}

parameter_set! {
    /// ML-DSA-65.
    MlDsa65 in mldsa65,
    public_key: 1952,
    private_key: 4032,
    signature: 3309,
    functions: "cpb_mldsa65_keypair_internal", "cpb_mldsa65_signature_internal", "cpb_mldsa65_verify_internal"
}

parameter_set! {
    /// ML-DSA-87.
    MlDsa87 in mldsa87,
    public_key: 2592,
    private_key: 4896,
    signature: 4627,
    functions: "cpb_mldsa87_keypair_internal", "cpb_mldsa87_signature_internal", "cpb_mldsa87_verify_internal"
}

#[cfg(test)]
mod tests;

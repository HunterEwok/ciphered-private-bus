// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! ML-DSA (FIPS 204) from the C library [mldsa-native](https://github.com/pq-code-package/mldsa-native),
//! behind safe functions, for a build of **Ciphered Private Bus** with little memory.
//!
//! The crate holds the sources of a release of that library unchanged, and compiles them with the
//! option of the library for less memory. It has something in it only in a build with
//! `--cfg cpb_mldsa_backend="mldsa_native"`, which needs a C compiler; in any other it is empty.
//!
//! # What a caller gives
//!
//! The functions are those that FIPS 204 calls internal, in the form that takes the message
//! representative mu in place of the message. The caller computes mu, and draws the seed of a key pair
//! and the random bytes of a signature. Nothing here allocates memory or asks the system for anything.
//!
//! # Unsafe code
//!
//! Every call of the library is allowed where it stands. The library is given pointers to arrays of
//! the lengths its header names, which the type of each argument holds, reads and writes nothing
//! else, and keeps no pointer.

#![cfg_attr(not(test), no_std)]

#[cfg(cpb_mldsa_backend = "mldsa_native")]
mod parameter_sets;

#[cfg(cpb_mldsa_backend = "mldsa_native")]
pub use parameter_sets::{
    Error, MlDsa44, MlDsa65, MlDsa87, ParameterSet, RANDOMNESS_LENGTH, REPRESENTATIVE_LENGTH, SEED_LENGTH,
};

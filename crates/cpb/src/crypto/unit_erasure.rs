// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The states of the hashes and ciphers of each suite erase themselves when dropped (format 15):
//! each crate is built with its erasure. HMAC holds two states of its hash, so it erases what the
//! hash erases.

/// Builds only for a type that erases itself when dropped.
const fn erased_on_drop<T: zeroize::ZeroizeOnDrop>() {}

#[test]
fn the_hashes_and_ciphers_of_the_suites_of_the_build_erase_their_states() {
    erased_on_drop::<sha2::Sha256>();
    #[cfg(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003"))]
    erased_on_drop::<chacha20poly1305::ChaCha20Poly1305>();
    #[cfg(any(feature = "suite-0x0002", feature = "suite-0x0003"))]
    erased_on_drop::<sha3::Sha3_256>();
    #[cfg(any(feature = "suite-0x0002", feature = "suite-0x0003", feature = "suite-0x0004"))]
    erased_on_drop::<shake::Shake256>();
    #[cfg(feature = "suite-0x0004")]
    erased_on_drop::<sha2::Sha384>();
    #[cfg(feature = "suite-0x0004")]
    erased_on_drop::<sha2::Sha512>();
    #[cfg(any(feature = "suite-0x0004", feature = "suite-0x0006"))]
    erased_on_drop::<aes_gcm::Aes256Gcm>();
    #[cfg(any(feature = "suite-0x0001", feature = "suite-0x0002", feature = "suite-0x0003"))]
    erased_on_drop::<chacha20::ChaCha20>();
    #[cfg(feature = "suite-0x0004")]
    erased_on_drop::<ctr::Ctr32BE<aes_gcm::aes::Aes256>>();
    #[cfg(feature = "suite-0x0005")]
    erased_on_drop::<kuznyechik::Kuznyechik>();
    #[cfg(feature = "suite-0x0006")]
    erased_on_drop::<ctr::Ctr32BE<sm4::Sm4>>();
    #[cfg(feature = "suite-0x0005")]
    erased_on_drop::<streebog::Streebog256>();
    #[cfg(feature = "suite-0x0005")]
    erased_on_drop::<streebog::Streebog512>();
    #[cfg(feature = "suite-0x0006")]
    erased_on_drop::<sm3::Sm3>();
}

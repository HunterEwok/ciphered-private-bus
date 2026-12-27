// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! The states of the hashes and ciphers of each suite erase themselves when dropped (format 15):
//! each crate is built with its erasure. HMAC holds two states of its hash, so it erases what the
//! hash erases. The private keys of the crates erase themselves too; a scalar of a curve does not,
//! and the suites keep each in `Zeroizing`.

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
    #[cfg(feature = "suite-0x0006")]
    erased_on_drop::<sm4::Sm4>();
    #[cfg(feature = "suite-0x0005")]
    erased_on_drop::<streebog::Streebog256>();
    #[cfg(feature = "suite-0x0005")]
    erased_on_drop::<streebog::Streebog512>();
    #[cfg(feature = "suite-0x0006")]
    erased_on_drop::<sm3::Sm3>();
}

/// The manifest of this crate.
const MANIFEST: &str = include_str!("../../Cargo.toml");

/// The crates that erase a key, or a state made from one, only when built with their feature
/// `zeroize`. Poly1305, GHASH (in the crate `polyval`), the reader of SHAKE and HMAC (in its two
/// hashes) erase themselves so without saying it by `ZeroizeOnDrop`: for them the manifest is what
/// a test can check.
const BUILT_WITH_ERASURE: [&str; 20] = [
    "sha2",
    "hmac",
    "chacha20poly1305",
    "chacha20",
    "cipher",
    "poly1305",
    "aes-gcm",
    "ghash",
    "ctr",
    "slh-dsa",
    "ml-kem",
    "x25519-dalek",
    "sha3",
    "shake",
    "streebog",
    "kuznyechik",
    "crypto-bigint",
    "sm3",
    "sm4",
    "ml-dsa",
];

#[test]
fn every_crate_that_holds_a_key_or_a_state_made_from_one_is_built_with_its_erasure() {
    for name in BUILT_WITH_ERASURE {
        let start = format!("{name} = {{");
        let lines: Vec<&str> = MANIFEST.lines().filter(|line| line.starts_with(&start)).collect();
        assert_eq!(lines.len(), 1, "{name}");
        assert!(lines[0].contains("\"zeroize\""), "{}", lines[0]);
    }
}

#[test]
fn the_private_keys_of_the_suites_of_the_build_erase_themselves() {
    #[cfg(feature = "suite-0x0002")]
    erased_on_drop::<slh_dsa::SigningKey<slh_dsa::Sha2_192s>>();
    #[cfg(any(feature = "suite-0x0002", feature = "suite-0x0003"))]
    erased_on_drop::<x25519_dalek::StaticSecret>();
    #[cfg(any(feature = "suite-0x0002", feature = "suite-0x0003"))]
    erased_on_drop::<ml_kem::DecapsulationKey<ml_kem::MlKem768>>();
    #[cfg(feature = "suite-0x0004")]
    erased_on_drop::<ml_kem::DecapsulationKey<ml_kem::MlKem1024>>();
    #[cfg(all(feature = "suite-0x0002", not(cpb_mldsa_backend = "mldsa_native")))]
    erased_on_drop::<ml_dsa::SigningKey<ml_dsa::MlDsa44>>();
    #[cfg(all(feature = "suite-0x0002", not(cpb_mldsa_backend = "mldsa_native")))]
    erased_on_drop::<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa44>>();
    #[cfg(all(feature = "suite-0x0003", not(cpb_mldsa_backend = "mldsa_native")))]
    erased_on_drop::<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65>>();
    #[cfg(all(any(feature = "suite-0x0003", feature = "suite-0x0004"), not(cpb_mldsa_backend = "mldsa_native")))]
    erased_on_drop::<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa87>>();
}

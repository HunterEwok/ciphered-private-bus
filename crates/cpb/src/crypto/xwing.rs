// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! X-Wing (\[XWING\], draft-connolly-cfrg-xwing-kem-11), the key encapsulation of suites 0x0002
//! and 0x0003 (format 4.4, 4.5), as an HPKE KEM (\[XWING\], Section 5.6).
//!
//! X-Wing is written here from \[XWING\], Section 5, over ML-KEM-768 of the `ml-kem` crate,
//! X25519 of the `x25519-dalek` crate, SHA3-256 of the `sha3` crate and SHAKE256 of the `shake`
//! crate, so that every secret it holds is one this crate erases and no part of it needs an
//! allocator.
//!
//! - The private key is the 32-byte decapsulation key `sk` (\[XWING\], Section 5.1).
//! - `DeriveKeyPair(ikm)` is `GenerateKeyPairDerand(SHAKE256(ikm, 32))` (\[XWING\], Section 5.6).
//! - `Encap` is `EncapsulateDerand(pk, eseed)` with 64 bytes of the generator of the core
//!   (\[XWING\], Section 5.4.1); it fails where the encapsulation key of ML-KEM-768 does not pass
//!   the check of FIPS 203, Section 7.2 (format 4.9).
//! - `Decap` never fails on an encapsulation of the right length (format 4.9).

use ml_kem::array::Array;
use ml_kem::{Decapsulate, KeyExport, MlKem768, Seed};
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::{CryptoError, write_exact};

/// Bytes of the decapsulation key, `Nsk` (\[XWING\], Section 5.1).
pub(super) const PRIVATE_KEY_LENGTH: usize = 32;
/// Bytes of the encapsulation key, `Npk` (\[XWING\], Section 5.1; format 4.2 Nks).
pub(super) const PUBLIC_KEY_LENGTH: usize = 1216;
/// Bytes of the ciphertext, `Nenc` (\[XWING\], Section 5.1).
pub(super) const ENCAPSULATION_LENGTH: usize = 1120;
/// Bytes of `eseed` (\[XWING\], Section 5.4.1).
pub(super) const ENCAPSULATION_RANDOMNESS_LENGTH: usize = 64;
/// Bytes of the shared secret (\[XWING\], Section 5.1).
const SHARED_SECRET_LENGTH: usize = 32;
/// Bytes of the encapsulation key of ML-KEM-768, `pk_M` (\[XWING\], Section 5.4).
const MLKEM_PUBLIC_KEY_LENGTH: usize = 1184;
/// Bytes of the ciphertext of ML-KEM-768, `ct_M` (\[XWING\], Section 5.5).
const MLKEM_CIPHERTEXT_LENGTH: usize = 1088;
/// Bytes of an X25519 scalar, point and shared secret (RFC 7748, Section 5).
const X25519_LENGTH: usize = 32;
/// Bytes of the randomness of the encapsulation of ML-KEM-768 at the start of `eseed`.
const MLKEM_RANDOMNESS_LENGTH: usize = 32;
/// `XWingLabel`, `\./` then `/^\` (\[XWING\], Section 5.3).
const LABEL: &[u8] = br"\.//^\";

/// The keys of `expandDecapsulationKey(sk)` (\[XWING\], Section 5.2). The decapsulation key of
/// ML-KEM and the X25519 scalar erase themselves when dropped.
struct Expanded {
    mlkem: ml_kem::DecapsulationKey<MlKem768>,
    x25519: StaticSecret,
    x25519_public: PublicKey,
}

/// `expandDecapsulationKey(sk)` (\[XWING\], Section 5.2).
fn expand(private: &[u8]) -> Result<Expanded, CryptoError> {
    if private.len() != PRIVATE_KEY_LENGTH {
        return Err(CryptoError::Length);
    }
    let mut hash = Shake256::default();
    hash.update(private);
    let mut reader = hash.finalize_xof();
    let mut seed = Zeroizing::new(Seed::default());
    reader.read(&mut seed);
    let mut scalar = Zeroizing::new([0; X25519_LENGTH]);
    reader.read(&mut *scalar);
    let mlkem = ml_kem::DecapsulationKey::<MlKem768>::from_seed(*seed);
    let x25519 = StaticSecret::from(*scalar);
    let x25519_public = PublicKey::from(&x25519);
    Ok(Expanded { mlkem, x25519, x25519_public })
}

/// The four inputs of `Combiner` (\[XWING\], Section 5.3).
struct CombinerInput<'a> {
    mlkem_secret: &'a [u8],
    x25519_secret: &'a [u8],
    x25519_ciphertext: &'a [u8],
    x25519_public: &'a [u8],
}

/// `Combiner(ss_M, ss_X, ct_X, pk_X)` (\[XWING\], Section 5.3).
fn combine(input: &CombinerInput<'_>, shared: &mut [u8]) -> Result<(), CryptoError> {
    let mut hash = Sha3_256::new();
    for part in [input.mlkem_secret, input.x25519_secret, input.x25519_ciphertext, input.x25519_public, LABEL] {
        Digest::update(&mut hash, part);
    }
    let secret = Zeroizing::new(hash.finalize());
    write_exact(shared, &secret)
}

/// Writes `pk_M || pk_X` of `keys` into `public`.
fn write_public(keys: &Expanded, public: &mut [u8]) -> Result<(), CryptoError> {
    if public.len() != PUBLIC_KEY_LENGTH {
        return Err(CryptoError::Length);
    }
    let (mlkem, x25519) = public.split_at_mut(MLKEM_PUBLIC_KEY_LENGTH);
    write_exact(mlkem, &keys.mlkem.encapsulation_key().to_bytes())?;
    write_exact(x25519, keys.x25519_public.as_bytes())
}

/// `[u8; 32]` of a 32-byte slice.
fn x25519_bytes(bytes: &[u8]) -> Result<[u8; X25519_LENGTH], CryptoError> {
    <[u8; X25519_LENGTH]>::try_from(bytes).map_err(|_| CryptoError::Length)
}

/// The encapsulation key of a decapsulation key, as `GenerateKeyPairDerand(sk)` gives it
/// (\[XWING\], Section 5.2.1).
pub(super) fn public_key(private: &[u8], public: &mut [u8]) -> Result<(), CryptoError> {
    write_public(&expand(private)?, public)
}

/// `DeriveKeyPair(ikm)` (\[XWING\], Section 5.6).
pub(super) fn derive_key_pair(ikm: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
    if private.len() != PRIVATE_KEY_LENGTH || public.len() != PUBLIC_KEY_LENGTH {
        return Err(CryptoError::Length);
    }
    let mut hash = Shake256::default();
    hash.update(ikm);
    let mut secret = Zeroizing::new([0; PRIVATE_KEY_LENGTH]);
    hash.finalize_xof().read(&mut *secret);
    public_key(&*secret, public)?;
    write_exact(private, &*secret)
}

/// `Encap(pk)` as `EncapsulateDerand(pk, eseed)` (\[XWING\], Sections 5.4.1 and 5.6).
pub(super) fn encapsulate(
    public: &[u8],
    randomness: &[u8],
    shared: &mut [u8],
    enc: &mut [u8],
) -> Result<(), CryptoError> {
    if public.len() != PUBLIC_KEY_LENGTH
        || randomness.len() != ENCAPSULATION_RANDOMNESS_LENGTH
        || shared.len() != SHARED_SECRET_LENGTH
        || enc.len() != ENCAPSULATION_LENGTH
    {
        return Err(CryptoError::Length);
    }
    let (mlkem_public, x25519_public) = public.split_at(MLKEM_PUBLIC_KEY_LENGTH);
    let (mlkem_randomness, x25519_randomness) = randomness.split_at(MLKEM_RANDOMNESS_LENGTH);
    let mlkem_public = Array::try_from(mlkem_public).map_err(|_| CryptoError::Length)?;
    let mlkem_key = ml_kem::EncapsulationKey::<MlKem768>::new(&mlkem_public).map_err(|_| CryptoError::Encoding)?;
    let x25519_public = PublicKey::from(x25519_bytes(x25519_public)?);
    let mlkem_randomness = Zeroizing::new(Array::try_from(mlkem_randomness).map_err(|_| CryptoError::Length)?);
    let (mlkem_ciphertext, mlkem_secret) = mlkem_key.encapsulate_deterministic(&mlkem_randomness);
    let mlkem_secret = Zeroizing::new(mlkem_secret);
    let ephemeral = StaticSecret::from(*Zeroizing::new(x25519_bytes(x25519_randomness)?));
    let x25519_ciphertext = PublicKey::from(&ephemeral);
    let x25519_secret = ephemeral.diffie_hellman(&x25519_public);
    combine(
        &CombinerInput {
            mlkem_secret: &mlkem_secret,
            x25519_secret: x25519_secret.as_bytes(),
            x25519_ciphertext: x25519_ciphertext.as_bytes(),
            x25519_public: x25519_public.as_bytes(),
        },
        shared,
    )?;
    let (mlkem_out, x25519_out) = enc.split_at_mut(MLKEM_CIPHERTEXT_LENGTH);
    write_exact(mlkem_out, &mlkem_ciphertext)?;
    write_exact(x25519_out, x25519_ciphertext.as_bytes())
}

/// `Decap(enc, sk)` (\[XWING\], Sections 5.5 and 5.6). The public key is checked for its length
/// only: X-Wing computes it again from the private key.
pub(super) fn decapsulate(enc: &[u8], private: &[u8], public: &[u8], shared: &mut [u8]) -> Result<(), CryptoError> {
    if enc.len() != ENCAPSULATION_LENGTH || public.len() != PUBLIC_KEY_LENGTH || shared.len() != SHARED_SECRET_LENGTH {
        return Err(CryptoError::Length);
    }
    let keys = expand(private)?;
    let (mlkem_ciphertext, x25519_ciphertext) = enc.split_at(MLKEM_CIPHERTEXT_LENGTH);
    let mlkem_ciphertext = Array::try_from(mlkem_ciphertext).map_err(|_| CryptoError::Length)?;
    let x25519_ciphertext = PublicKey::from(x25519_bytes(x25519_ciphertext)?);
    let mlkem_secret = Zeroizing::new(keys.mlkem.decapsulate(&mlkem_ciphertext));
    let x25519_secret = keys.x25519.diffie_hellman(&x25519_ciphertext);
    combine(
        &CombinerInput {
            mlkem_secret: &mlkem_secret,
            x25519_secret: x25519_secret.as_bytes(),
            x25519_ciphertext: x25519_ciphertext.as_bytes(),
            x25519_public: keys.x25519_public.as_bytes(),
        },
        shared,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lengths_add_up_as_in_the_draft() {
        assert_eq!(MLKEM_PUBLIC_KEY_LENGTH.checked_add(X25519_LENGTH), Some(PUBLIC_KEY_LENGTH));
        assert_eq!(MLKEM_CIPHERTEXT_LENGTH.checked_add(X25519_LENGTH), Some(ENCAPSULATION_LENGTH));
        assert_eq!(MLKEM_RANDOMNESS_LENGTH.checked_add(X25519_LENGTH), Some(ENCAPSULATION_RANDOMNESS_LENGTH));
    }
}

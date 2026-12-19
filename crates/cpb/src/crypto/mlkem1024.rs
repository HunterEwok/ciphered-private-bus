// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! ML-KEM-1024 (FIPS 203) as the HPKE KEM of suite 0x0004 (format 4.6, 11.2; \[HPKE-PQ\],
//! Section 3): the private key is the 64-byte seed `d || z`, from which `KeyGen_internal` makes
//! the encapsulation and decapsulation keys; `Encap` is `ML-KEM.Encaps` with the 32 bytes `m` it
//! draws given by the caller, `Decap` is `ML-KEM.Decaps`.

use ml_kem::array::Array;
use ml_kem::{Decapsulate, KeyExport, MlKem1024, Seed};
use zeroize::Zeroizing;

use super::{CryptoError, write_exact};

/// Bytes of the private key, the seed `d || z` (\[HPKE-PQ\], Section 3: Nsk).
pub(super) const PRIVATE_KEY_LENGTH: usize = 64;
/// Bytes of the encapsulation key, of a ciphertext and of the shared secret of ML-KEM-1024
/// (FIPS 203, Section 8, Table 3).
pub(super) const PUBLIC_KEY_LENGTH: usize = 1568;
pub(super) const ENCAPSULATION_LENGTH: usize = 1568;
pub(super) const SHARED_SECRET_LENGTH: usize = 32;
/// Bytes of `m`, the randomness of `ML-KEM.Encaps` (FIPS 203, Algorithm 20).
pub(super) const ENCAPSULATION_RANDOMNESS_LENGTH: usize = 32;

/// The decapsulation key of a seed, `KeyGen_internal(d, z)` (FIPS 203, Algorithm 16). It erases
/// itself when dropped.
fn expand(private: &[u8]) -> Result<ml_kem::DecapsulationKey<MlKem1024>, CryptoError> {
    let seed = Zeroizing::new(Seed::try_from(private).map_err(|_| CryptoError::Length)?);
    Ok(ml_kem::DecapsulationKey::<MlKem1024>::from_seed(*seed))
}

/// The encapsulation key of a seed.
pub(super) fn public_key(private: &[u8], public: &mut [u8]) -> Result<(), CryptoError> {
    write_exact(public, &expand(private)?.encapsulation_key().to_bytes())
}

/// A key pair from `ikm`: the 64 bytes of `ikm` are the seed `d || z`, so that a key pair is made
/// as `ML-KEM.KeyGen` makes it, from random bytes of the generator of the core (FIPS 203,
/// Algorithm 19; \[HPKE-PQ\], Section 3, `GenerateKeyPair`).
pub(super) fn derive_key_pair(ikm: &[u8], private: &mut [u8], public: &mut [u8]) -> Result<(), CryptoError> {
    if ikm.len() != PRIVATE_KEY_LENGTH || private.len() != PRIVATE_KEY_LENGTH {
        return Err(CryptoError::Length);
    }
    public_key(ikm, public)?;
    write_exact(private, ikm)
}

/// `Encap(pk)`: `ML-KEM.Encaps` with `randomness` as `m` (FIPS 203, Algorithms 17 and 20). A key
/// that fails the check of FIPS 203, Section 7.2 is refused with [`CryptoError::Encoding`].
pub(super) fn encapsulate(
    public: &[u8],
    randomness: &[u8],
    shared: &mut [u8],
    enc: &mut [u8],
) -> Result<(), CryptoError> {
    if randomness.len() != ENCAPSULATION_RANDOMNESS_LENGTH
        || shared.len() != SHARED_SECRET_LENGTH
        || enc.len() != ENCAPSULATION_LENGTH
    {
        return Err(CryptoError::Length);
    }
    let public = Array::try_from(public).map_err(|_| CryptoError::Length)?;
    let key = ml_kem::EncapsulationKey::<MlKem1024>::new(&public).map_err(|_| CryptoError::Encoding)?;
    let randomness = Zeroizing::new(Array::try_from(randomness).map_err(|_| CryptoError::Length)?);
    let (ciphertext, secret) = key.encapsulate_deterministic(&randomness);
    let secret = Zeroizing::new(secret);
    write_exact(enc, &ciphertext)?;
    write_exact(shared, &secret)
}

/// `Decap(enc, sk)`: `ML-KEM.Decaps` with the decapsulation key of the seed (FIPS 203,
/// Algorithm 21; \[HPKE-PQ\], Section 3). A ciphertext that does not match gives the implicit
/// rejection secret, not an error. The public key is checked for its length only: the seed
/// gives it again.
pub(super) fn decapsulate(enc: &[u8], private: &[u8], public: &[u8], shared: &mut [u8]) -> Result<(), CryptoError> {
    if public.len() != PUBLIC_KEY_LENGTH || shared.len() != SHARED_SECRET_LENGTH {
        return Err(CryptoError::Length);
    }
    let key = expand(private)?;
    let ciphertext = Array::try_from(enc).map_err(|_| CryptoError::Length)?;
    let secret = Zeroizing::new(key.decapsulate(&ciphertext));
    write_exact(shared, &secret)
}

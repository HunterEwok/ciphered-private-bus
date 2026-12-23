// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 HunterEwok

//! Signatures over `SignatureContent` (format 3.4): the cipher suite and the Group in which a
//! message is made, then its to-be-signed bytes. The content is given to the signature algorithm
//! in parts, so no caller copies the message behind the prefix.

use crate::codec::Group;
use crate::crypto::{CryptoError, Signer, SuiteCrypto};

/// The parts of `SignatureContent`: `cipher_suite`, the three fields of `group`, `to_be_signed`.
const CONTENT_PARTS: usize = 5;

/// The encoded `cipher_suite` and `epoch`, which the parts borrow.
struct Prefix {
    suite: [u8; 2],
    epoch: [u8; 2],
}

/// Checks the lengths of `group` for the suite of `crypto` and gives the encoded numbers.
fn prefix(crypto: &dyn SuiteCrypto, group: &Group<'_>) -> Result<Prefix, CryptoError> {
    let lengths = crypto.suite().lengths();
    if group.owner_key.len() != lengths.owner_key || group.next_owner_key_hash.len() != lengths.hash {
        return Err(CryptoError::Length);
    }
    Ok(Prefix { suite: crypto.suite().value().to_be_bytes(), epoch: group.epoch.to_be_bytes() })
}

/// The parts of `SignatureContent` for `group` and `to_be_signed`.
fn content<'p>(prefix: &'p Prefix, group: &Group<'p>, to_be_signed: &'p [u8]) -> [&'p [u8]; CONTENT_PARTS] {
    [&prefix.suite, group.owner_key, &prefix.epoch, group.next_owner_key_hash, to_be_signed]
}

/// Verifies `signature` by `signer` with `public_key` over the `SignatureContent` of `group` and
/// `to_be_signed` (format 3.4, 4.9).
///
/// # Errors
///
/// [`CryptoError::Length`] if a field of `group` has the wrong length for the suite, and every
/// error of [`SuiteCrypto::verify`]: each is a signature that does not verify.
pub fn verify_signed(
    crypto: &dyn SuiteCrypto,
    signer: Signer,
    public_key: &[u8],
    group: &Group<'_>,
    to_be_signed: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let prefix = prefix(crypto, group)?;
    crypto.verify(signer, public_key, &content(&prefix, group, to_be_signed), signature)
}

/// Signs, by `signer` with `private_key`, the `SignatureContent` of `group` and `to_be_signed`
/// (format 3.4, 4.9), with `randomness` from the generator of the core.
///
/// # Errors
///
/// [`CryptoError::Length`] if a field of `group` has the wrong length for the suite, and every
/// error of [`SuiteCrypto::sign`].
#[cfg(any(test, feature = "key-in-library"))]
pub fn sign_signed(
    crypto: &dyn SuiteCrypto,
    signer: Signer,
    private_key: &[u8],
    group: &Group<'_>,
    to_be_signed: &[u8],
    randomness: &[u8],
    signature: &mut [u8],
) -> Result<(), CryptoError> {
    let prefix = prefix(crypto, group)?;
    crypto.sign(signer, private_key, &content(&prefix, group, to_be_signed), randomness, signature)
}

#[cfg(test)]
mod tests;
